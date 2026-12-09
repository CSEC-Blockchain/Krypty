import { describe, expect, it } from "vitest";
import { checkRedirects } from "@/lib/scanner/checks/redirects";
import { ctxWithScript, makeCtx } from "./helpers";

const ids = (c: ReturnType<typeof makeCtx>) => checkRedirects(c).map((f) => f.ruleId);

describe("checkRedirects", () => {
  it("flags unguarded DOM redirect sink", () => {
    const body = `const next = new URLSearchParams(location.search).get('redirect');\nwindow.location.href = next;`;
    expect(ids(ctxWithScript(body))).toContain("redirects.dom-sink");
  });

  it("does not flag a guarded sink", () => {
    const body = `const next = new URLSearchParams(location.search).get('redirect');\nif (next.startsWith('/')) { window.location.href = next; }`;
    expect(ids(ctxWithScript(body))).not.toContain("redirects.dom-sink");
  });

  it("ignores redirects to constant destinations", () => {
    expect(ids(ctxWithScript(`window.location.href = "/home";`))).toEqual([]);
  });

  it("flags links passing external URL in a redirect param", () => {
    const c = makeCtx({ documentHtml: `<a href="/login?returnTo=https://evil.example.org/">Login</a>` });
    const f = checkRedirects(c).find((x) => x.ruleId === "redirects.param-external-url");
    expect(f).toBeDefined();
    expect(f!.classification).toBe("Heuristic");
  });

  it("does not flag relative returnTo values", () => {
    expect(ids(makeCtx({ documentHtml: `<a href="/login?returnTo=/dashboard">x</a>` }))).toEqual([]);
  });

  it("confirms an observed open redirect from a URL param", () => {
    const target = new URL("https://dapp.example.com/go?next=https://evil.example.org/x");
    const c = makeCtx({
      target,
      http: { redirects: [{ url: target.href, status: 302, location: "https://evil.example.org/x" }] },
    });
    const f = checkRedirects(c).find((x) => x.ruleId === "redirects.open-redirect-observed");
    expect(f).toBeDefined();
    expect(f!.classification).toBe("Confirmed");
  });

  it("reports an external redirect not driven by a param only as an observation", () => {
    const c = makeCtx({ http: { redirects: [{ url: "https://dapp.example.com/", status: 301, location: "https://other.example.org/" }] } });
    const r = checkRedirects(c);
    expect(r.map((f) => f.ruleId)).toEqual(["redirects.cross-site-hop"]);
    expect(r[0]!.severity).toBe("Informational");
  });
});
