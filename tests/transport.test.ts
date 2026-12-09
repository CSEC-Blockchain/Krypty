import { describe, expect, it } from "vitest";
import { checkTransport } from "@/lib/scanner/checks/transport";
import type { ObservedRequest } from "@/lib/scanner/types";
import { makeCtx } from "./helpers";

const req = (url: string, resourceType: string): ObservedRequest => ({ url, method: "GET", resourceType, status: 200, outcome: "fulfilled" });
const find = (c: ReturnType<typeof makeCtx>, id: string) => checkTransport(c).find((f) => f.ruleId === id);

describe("checkTransport", () => {
  it("flags http final URL as plain-http High", () => {
    const f = find(makeCtx({ target: "http://dapp.example.com/" }), "transport.plain-http");
    expect(f?.severity).toBe("High");
  });

  it("returns nothing for a clean https page", () => {
    expect(checkTransport(makeCtx({ http: { httpVariant: { status: 301, location: "https://dapp.example.com/" } } }))).toEqual([]);
  });

  it("flags http script request on https page as insecure-active", () => {
    const f = find(makeCtx({ requests: [req("http://cdn.example.org/lib.js", "script")] }), "transport.insecure-active");
    expect(f?.severity).toBe("High");
  });

  it("flags http image as insecure-passive Low (and not active)", () => {
    const c = makeCtx({ requests: [req("http://cdn.example.org/logo.png", "image")] });
    expect(find(c, "transport.insecure-passive")?.severity).toBe("Low");
    expect(find(c, "transport.insecure-active")).toBeUndefined();
  });

  it("flags http form action", () => {
    const c = makeCtx({ documentHtml: `<form action="http://forms.example.org/submit" method="post"></form>` });
    expect(find(c, "transport.insecure-form")).toBeDefined();
  });

  it("flags httpVariant 200 on https as no-https-redirect", () => {
    expect(find(makeCtx({ http: { httpVariant: { status: 200 } } }), "transport.no-https-redirect")).toBeDefined();
  });

  it("does not flag httpVariant 301 to https", () => {
    const c = makeCtx({ http: { httpVariant: { status: 301, location: "https://dapp.example.com/" } } });
    expect(find(c, "transport.no-https-redirect")).toBeUndefined();
  });

  it("ignores httpVariant when the probe failed (status null)", () => {
    expect(find(makeCtx({ http: { httpVariant: { status: null, error: "ECONNREFUSED" } } }), "transport.no-https-redirect")).toBeUndefined();
  });

  it("flags redirect downgrade hop", () => {
    const c = makeCtx({ http: { redirects: [{ url: "https://dapp.example.com/", status: 302, location: "http://dapp.example.com/app" }] } });
    expect(find(c, "transport.redirect-downgrade")?.severity).toBe("High");
  });
});
