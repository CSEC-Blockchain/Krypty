import { describe, expect, it } from "vitest";
import { checkAuth } from "@/lib/scanner/checks/auth";
import { ctxWithScript, makeCtx } from "./helpers";

const ids = (c: ReturnType<typeof makeCtx>) => checkAuth(c).map((f) => f.ruleId);
const HEAD = "dapp.example.com wants you to sign in with your Ethereum account:\\n0xabc\\n\\nURI: https://dapp.example.com\\nVersion: 1\\nChain ID: 1";

describe("checkAuth", () => {
  it("flags SIWE message without Nonce", () => {
    expect(ids(ctxWithScript(`const msg = "${HEAD}";`))).toContain("auth.siwe-no-nonce");
  });

  it("accepts SIWE message with Nonce, Issued At and Expiration Time", () => {
    const body = `const msg = "${HEAD}\\nNonce: " + n + "\\nIssued At: " + a + "\\nExpiration Time: " + e;`;
    expect(ids(ctxWithScript(body))).toEqual([]);
  });

  it("flags SIWE with Nonce but no timestamps as lower-severity no-expiry", () => {
    const f = checkAuth(ctxWithScript(`const msg = "${HEAD}\\nNonce: " + n;`));
    expect(f.map((x) => x.ruleId)).toEqual(["auth.siwe-no-expiry"]);
    expect(f[0]!.severity).toBe("Low");
  });

  it("flags Math.random nonce", () => {
    expect(ids(ctxWithScript(`const nonce = Math.random().toString(36).slice(2);`))).toContain("auth.client-nonce");
  });

  it("flags auth token in localStorage", () => {
    expect(ids(ctxWithScript(`localStorage.setItem('authToken', t);`))).toContain("auth.token-in-web-storage");
  });

  it("flags session cookie without flags", () => {
    const c = makeCtx({ http: { setCookies: ["sessionid=<redacted>; Path=/"] } });
    const f = checkAuth(c).find((x) => x.ruleId === "auth.cookie-flags");
    expect(f).toBeDefined();
    expect(f!.title).toContain("HttpOnly");
    expect(f!.severity).toBe("Medium");
  });

  it("accepts a properly flagged session cookie", () => {
    const c = makeCtx({ http: { setCookies: ["sessionid=<redacted>; Path=/; Secure; HttpOnly; SameSite=Lax"] } });
    expect(ids(c)).toEqual([]);
  });

  it("ignores non-session cookies", () => {
    expect(ids(makeCtx({ http: { setCookies: ["theme=dark; Path=/"] } }))).toEqual([]);
  });
});
