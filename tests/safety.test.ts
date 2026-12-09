import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import http from "node:http";
import dns from "node:dns";
import type { AddressInfo } from "node:net";
import { checkIp } from "@/lib/scanner/safety/ip-policy";
import { validateUrl, normalizeTargetInput } from "@/lib/scanner/safety/url-validate";
import { safeFetch } from "@/lib/scanner/safety/safe-fetch";

describe("IP policy", () => {
  it.each([
    "127.0.0.1",
    "127.10.0.5",
    "10.1.2.3",
    "172.16.0.1",
    "172.31.255.255",
    "192.168.1.1",
    "169.254.169.254",
    "100.64.0.1",
    "0.0.0.0",
    "224.0.0.1",
    "255.255.255.255",
    "::1",
    "::",
    "fe80::1",
    "fd00::1",
    "fc00::abcd",
    "::ffff:127.0.0.1",
    "::ffff:7f00:1",
    "::ffff:169.254.169.254",
    "::127.0.0.1",
    "64:ff9b::a9fe:a9fe",
    "not-an-ip",
  ])("blocks %s", (ip) => {
    expect(checkIp(ip).allowed).toBe(false);
  });

  it.each(["93.184.216.34", "1.1.1.1", "8.8.8.8", "172.32.0.1", "2606:4700:4700::1111", "2a00:1450:4001:80b::200e"])("allows public %s", (ip) => {
    expect(checkIp(ip).allowed).toBe(true);
  });
});

describe("URL validation", () => {
  it.each([
    "file:///etc/passwd",
    "ftp://example.com/",
    "javascript:alert(1)",
    "data:text/html,hi",
    "gopher://example.com/",
    "http://localhost/",
    "http://LOCALHOST./",
    "http://app.localhost/",
    "http://127.0.0.1/",
    "http://2130706433/", // decimal-encoded 127.0.0.1 (normalised by WHATWG URL)
    "http://0x7f.1/",
    "http://017700000001/",
    "http://[::1]/",
    "http://[::ffff:127.0.0.1]/",
    "http://169.254.169.254/latest/meta-data/",
    "http://metadata.google.internal/",
    "http://service.internal/",
    "http://printer.local/",
    "http://intranet/",
    "https://user:pass@example.com/",
    "https://example.com:22/",
    "https://example.com:6379/",
  ])("rejects %s", (u) => {
    expect(() => validateUrl(u)).toThrow();
  });

  it.each(["https://example.com/", "http://example.com/path?q=1", "https://app.uniswap.org:443/#/swap", "https://example.com:8443/"])("accepts %s", (u) => {
    expect(validateUrl(u).href).toBeTruthy();
  });

  it("adds https:// when no scheme is supplied", () => {
    expect(normalizeTargetInput("app.example.com")).toBe("https://app.example.com");
  });
});

describe("safeFetch SSRF protections", () => {
  let server: http.Server;
  let origin = "";
  const SECRET_COOKIE = "s3cr3t-session-value-should-never-be-stored";

  beforeAll(async () => {
    server = http.createServer((req, res) => {
      if (req.url === "/to-metadata") {
        res.writeHead(302, { location: "http://169.254.169.254/latest/meta-data/" }).end();
      } else if (req.url === "/to-loopback-other-port") {
        res.writeHead(302, { location: "http://127.0.0.1:1/" }).end();
      } else if (req.url === "/to-localhost") {
        res.writeHead(302, { location: `http://localhost:${(server.address() as AddressInfo).port}/` }).end();
      } else if (req.url === "/to-file") {
        res.writeHead(302, { location: "file:///etc/passwd" }).end();
      } else if (req.url === "/loop") {
        res.writeHead(302, { location: "/loop" }).end();
      } else if (req.url === "/big") {
        res.writeHead(200, { "content-type": "text/plain" });
        res.end(Buffer.alloc(3 * 1024 * 1024, "a"));
      } else if (req.url === "/cookie") {
        res.writeHead(200, { "set-cookie": `session=${SECRET_COOKIE}; Path=/; HttpOnly`, "content-type": "text/html" }).end("ok");
      } else if (req.url === "/echo-headers") {
        res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify(req.headers));
      } else {
        res.writeHead(200, { "content-type": "text/html" }).end("<html>ok</html>");
      }
    });
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
    origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
    // Only this exact origin is allow-listed for the test, mirroring the fixture escape hatch.
    process.env.KRYPTY_FIXTURE_ORIGINS = origin;
  });

  afterAll(async () => {
    delete process.env.KRYPTY_FIXTURE_ORIGINS;
    await new Promise((r) => server.close(r));
    vi.restoreAllMocks();
  });

  it("fetches the allow-listed fixture origin", async () => {
    const r = await safeFetch(`${origin}/`);
    expect(r.status).toBe(200);
  });

  it("blocks loopback when the origin is not allow-listed", async () => {
    await expect(safeFetch("http://127.0.0.1:1/")).rejects.toThrow(/Port|blocked|not allowed/i);
  });

  it("re-validates redirects and refuses cloud metadata", async () => {
    await expect(safeFetch(`${origin}/to-metadata`)).rejects.toThrow(/Redirect to prohibited destination/);
  });

  it("refuses redirects to other loopback ports", async () => {
    await expect(safeFetch(`${origin}/to-loopback-other-port`)).rejects.toThrow(/prohibited destination/);
  });

  it("refuses redirects to localhost hostnames", async () => {
    await expect(safeFetch(`${origin}/to-localhost`)).rejects.toThrow(/prohibited destination/);
  });

  it("refuses redirects to non-HTTP schemes", async () => {
    await expect(safeFetch(`${origin}/to-file`)).rejects.toThrow(/prohibited destination/);
  });

  it("bounds redirect loops", async () => {
    await expect(safeFetch(`${origin}/loop`)).rejects.toThrow(/Too many redirects/);
  });

  it("does not follow redirects when maxRedirects is 0 (browser routing mode)", async () => {
    const r = await safeFetch(`${origin}/to-metadata`, { maxRedirects: 0 });
    expect(r.status).toBe(302);
    expect(r.redirects).toHaveLength(0);
  });

  it("truncates oversized responses", async () => {
    const r = await safeFetch(`${origin}/big`, { maxBytes: 512 * 1024 });
    expect(r.truncated).toBe(true);
    expect(r.body.length).toBeLessThanOrEqual(512 * 1024);
  });

  it("never stores cookie values", async () => {
    const r = await safeFetch(`${origin}/cookie`);
    expect(r.setCookies[0]).toContain("session=<redacted>");
    expect(JSON.stringify(r)).not.toContain(SECRET_COOKIE);
  });

  it("never forwards cookies or authorization headers", async () => {
    const r = await safeFetch(`${origin}/echo-headers`, { headers: { cookie: "a=b", authorization: "Bearer x", "accept-language": "en" } });
    const echoed = JSON.parse(r.body.toString()) as Record<string, string>;
    expect(echoed.cookie).toBeUndefined();
    expect(echoed.authorization).toBeUndefined();
    expect(echoed["accept-language"]).toBe("en");
  });

  it("blocks hostnames that resolve to private addresses (DNS rebinding)", async () => {
    const spy = vi.spyOn(dns, "lookup").mockImplementation(((_h: string, _o: unknown, cb: (e: null, a: dns.LookupAddress[]) => void) =>
      cb(null, [{ address: "10.0.0.7", family: 4 }])) as unknown as typeof dns.lookup);
    await expect(safeFetch("http://rebind.attacker-controlled.test/")).rejects.toThrow(/resolves to private/);
    spy.mockRestore();
  });

  it("blocks when ANY resolved address is prohibited", async () => {
    const spy = vi.spyOn(dns, "lookup").mockImplementation(((_h: string, _o: unknown, cb: (e: null, a: dns.LookupAddress[]) => void) =>
      cb(null, [
        { address: "93.184.216.34", family: 4 },
        { address: "169.254.169.254", family: 4 },
      ])) as unknown as typeof dns.lookup);
    await expect(safeFetch("http://mixed.attacker-controlled.test/")).rejects.toThrow(/link-local/);
    spy.mockRestore();
  });

  it("blocks IPv4-mapped IPv6 DNS answers", async () => {
    const spy = vi.spyOn(dns, "lookup").mockImplementation(((_h: string, _o: unknown, cb: (e: null, a: dns.LookupAddress[]) => void) =>
      cb(null, [{ address: "::ffff:127.0.0.1", family: 6 }])) as unknown as typeof dns.lookup);
    await expect(safeFetch("http://mapped.attacker-controlled.test/")).rejects.toThrow(/blocked/);
    spy.mockRestore();
  });
});
