import { describe, expect, it } from "vitest";
import { checkHeaders } from "@/lib/scanner/checks/headers";
import { SEVERITY_ORDER } from "@/lib/scanner/scoring";
import { makeCtx } from "./helpers";

const STRONG = {
  "content-security-policy": "default-src 'self'; script-src 'self'; frame-ancestors 'none'; object-src 'none'",
  "strict-transport-security": "max-age=63072000; includeSubDomains; preload",
  "x-content-type-options": "nosniff",
  "referrer-policy": "strict-origin-when-cross-origin",
  "x-frame-options": "DENY",
};

const ids = (c: ReturnType<typeof makeCtx>) => checkHeaders(c).map((f) => f.ruleId);

describe("checkHeaders", () => {
  it("flags missing CSP, framing, HSTS, nosniff and referrer policy on an empty header set", () => {
    const r = ids(makeCtx());
    expect(r).toEqual(
      expect.arrayContaining(["headers.csp-missing", "headers.framing", "headers.hsts-missing", "headers.nosniff", "headers.referrer-policy"]),
    );
  });

  it("produces zero findings for a strong header set", () => {
    expect(checkHeaders(makeCtx({ http: { headers: STRONG } }))).toEqual([]);
  });

  it("flags a weak CSP containing 'unsafe-inline'", () => {
    const headers = { ...STRONG, "content-security-policy": "default-src 'self'; script-src 'self' 'unsafe-inline'; frame-ancestors 'none'" };
    const r = checkHeaders(makeCtx({ http: { headers } }));
    expect(r.map((f) => f.ruleId)).toEqual(["headers.csp-weak"]);
  });

  it("does not flag 'unsafe-inline' when a nonce is present", () => {
    const headers = { ...STRONG, "content-security-policy": "script-src 'self' 'nonce-abc' 'unsafe-inline'; frame-ancestors 'none'" };
    expect(ids(makeCtx({ http: { headers } }))).not.toContain("headers.csp-weak");
  });

  it("does not flag HSTS for http targets", () => {
    const c = makeCtx({ target: "http://dapp.example.com/", http: { headers: { ...STRONG, "strict-transport-security": "" } } });
    const r = ids({ ...c, http: { ...c.http, headers: { ...STRONG } } });
    expect(r.some((x) => x.startsWith("headers.hsts"))).toBe(false);
    const c2 = makeCtx({ finalUrl: "http://dapp.example.com/", http: { headers: {} } });
    expect(ids(c2).some((x) => x.startsWith("headers.hsts"))).toBe(false);
  });

  it("flags short HSTS max-age", () => {
    const headers = { ...STRONG, "strict-transport-security": "max-age=3600" };
    expect(ids(makeCtx({ http: { headers } }))).toEqual(["headers.hsts-short"]);
  });

  it("never reports header findings above Medium severity", () => {
    const all = [
      ...checkHeaders(makeCtx()),
      ...checkHeaders(makeCtx({ http: { headers: { ...STRONG, "content-security-policy": "script-src *", "strict-transport-security": "max-age=1", "referrer-policy": "unsafe-url" } } })),
    ];
    expect(all.length).toBeGreaterThan(5);
    for (const f of all) expect(SEVERITY_ORDER[f.severity], `${f.ruleId} is ${f.severity}`).toBeGreaterThanOrEqual(SEVERITY_ORDER.Medium);
  });
});
