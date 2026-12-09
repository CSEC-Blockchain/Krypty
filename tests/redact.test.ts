import { describe, expect, it } from "vitest";
import { fingerprint, redactSecret, scrubTokens } from "@/lib/scanner/redact";

const KEY = "sk_live_" + "51Hx7Kq2Lp9Zt4Vb8Nc3Wd6Y";
const HEX64 = "4c0883a69102937d" + "6231471b5dbb6204" + "fe512961708279f0" + "a1b2c3d4e5f60789";
const JWT = "eyJhbGciOiJIUzI1NiJ9" + "." + "eyJzdWIiOiIxMjM0NTY3ODkwIn0" + "." + "abcDEF123_-xyzXYZ456";

describe("redactSecret", () => {
  it("keeps only the prefix, plus length and fingerprint", () => {
    const out = redactSecret(KEY, 8);
    expect(out.startsWith("sk_live_")).toBe(true);
    expect(out).toContain(`len ${KEY.length}`);
    expect(out).toContain(`sha256:${fingerprint(KEY)}`);
    expect(out).not.toContain(KEY);
    expect(out).not.toContain(KEY.slice(9, -3));
  });

  it("fully masks short values", () => {
    const out = redactSecret("abcd1234", 4);
    expect(out).not.toContain("abcd1234");
    expect(out).toContain("sha256:");
  });

  it("produces stable, distinct fingerprints", () => {
    expect(fingerprint("a")).toBe(fingerprint("a"));
    expect(fingerprint("a")).not.toBe(fingerprint("b"));
  });
});

describe("scrubTokens", () => {
  it("redacts PEM blocks", () => {
    const pem = "-----BEGIN RSA PRIVATE " + "KEY-----\nMIIEowIBAAKCAQEAabcdef\n-----END RSA PRIVATE " + "KEY-----";
    const out = scrubTokens(`x ${pem} y`);
    expect(out).toContain("[REDACTED PRIVATE KEY]");
    expect(out).not.toContain("MIIEowIBAAKCAQEAabcdef");
  });

  it("redacts high-entropy 64-hex values", () => {
    const out = scrubTokens(`tx=${HEX64}`);
    expect(out).not.toContain(HEX64);
    expect(out).toContain("sha256:");
    expect(scrubTokens(`0x${HEX64}`)).not.toContain(HEX64);
  });

  it("redacts JWTs", () => {
    const out = scrubTokens(`token ${JWT}`);
    expect(out).not.toContain(JWT);
    expect(out).not.toContain("eyJzdWIiOiIxMjM0NTY3ODkwIn0");
  });

  it("leaves 0x + 64 'f' alone", () => {
    const s = `max=0x${"f".repeat(64)}`;
    expect(scrubTokens(s)).toBe(s);
  });
});
