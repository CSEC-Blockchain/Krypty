import { describe, expect, it } from "vitest";
import { parseRpcBody } from "@/lib/scanner/browser/inspect";

const ENDPOINT = "https://rpc.example.org/v1/abc";
const TARGET = "0xc0ffeec0ffeec0ffeec0ffeec0ffeec0ffeec0ff";
const ethCall = (id = 1, data = "0x70A08231000000000000000000000000") => ({
  jsonrpc: "2.0",
  id,
  method: "eth_call",
  params: [{ to: TARGET, data }, "latest"],
});

describe("parseRpcBody", () => {
  it("parses a single eth_call", () => {
    expect(parseRpcBody(JSON.stringify(ethCall()), ENDPOINT)).toEqual([
      { method: "eth_call", to: TARGET, selector: "0x70a08231", endpointHost: "rpc.example.org" },
    ]);
  });

  it("parses a batch and skips invalid items", () => {
    const body = JSON.stringify([ethCall(1), { jsonrpc: "2.0", id: 2, method: "eth_blockNumber", params: [] }, null, 5, { jsonrpc: "1.0", method: "x" }, { jsonrpc: "2.0", id: 3 }]);
    const out = parseRpcBody(body, ENDPOINT);
    expect(out.map((c) => c.method)).toEqual(["eth_call", "eth_blockNumber"]);
    expect(out[1]).toEqual({ method: "eth_blockNumber", to: undefined, selector: undefined, endpointHost: "rpc.example.org" });
  });

  it("drops a malformed target address and short data", () => {
    const out = parseRpcBody(JSON.stringify({ jsonrpc: "2.0", method: "eth_call", params: [{ to: "0x1234", data: "0x12" }] }), ENDPOINT);
    expect(out[0]).toMatchObject({ to: undefined, selector: undefined });
  });

  it("returns [] for non-JSON and non-RPC bodies", () => {
    expect(parseRpcBody("not json", ENDPOINT)).toEqual([]);
    expect(parseRpcBody(JSON.stringify({ hello: "world" }), ENDPOINT)).toEqual([]);
    expect(parseRpcBody(JSON.stringify("string"), ENDPOINT)).toEqual([]);
    expect(parseRpcBody(JSON.stringify(42), ENDPOINT)).toEqual([]);
    expect(parseRpcBody(null, ENDPOINT)).toEqual([]);
    expect(parseRpcBody("", ENDPOINT)).toEqual([]);
  });

  it("returns [] for an invalid endpoint URL", () => {
    expect(parseRpcBody(JSON.stringify(ethCall()), "not a url")).toEqual([]);
  });

  it("ignores oversized bodies and never throws on garbage", () => {
    expect(parseRpcBody("x".repeat(200_001), ENDPOINT)).toEqual([]);
    expect(() => parseRpcBody("\u0000{[", ENDPOINT)).not.toThrow();
    expect(() => parseRpcBody("[".repeat(100_000), ENDPOINT)).not.toThrow();
  });

  it("caps batches at 50 items and truncates long method names", () => {
    const batch = Array.from({ length: 80 }, (_, i) => ethCall(i));
    expect(parseRpcBody(JSON.stringify(batch), ENDPOINT)).toHaveLength(50);
    const long = parseRpcBody(JSON.stringify({ jsonrpc: "2.0", method: "m".repeat(200), params: [] }), ENDPOINT);
    expect(long[0]!.method).toHaveLength(64);
  });
});
