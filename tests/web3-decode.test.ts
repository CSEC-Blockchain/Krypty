import { describe, expect, it } from "vitest";
import { MAX_UINT256, toChecksumAddress } from "@/lib/scanner/web3/abi";
import { detectChain } from "@/lib/scanner/web3/chains";
import { decodeWalletCall, isNoteworthy } from "@/lib/scanner/web3/decode";
import type { WalletCall } from "@/lib/scanner/types";

const HOST = "dapp.example.com";
const NOW = 1_700_000_000;
const SPENDER = "0xbad0bad0bad0bad0bad0bad0bad0bad0bad0bad0";
const TOKEN = "0xc0ffeec0ffeec0ffeec0ffeec0ffeec0ffeec0ff";
const USER = "0x1111111111111111111111111111111111111111";
const word = (hex: string) => hex.replace(/^0x/, "").padStart(64, "0");

const call = (method: string, params?: unknown): WalletCall => ({
  method,
  atMs: 10,
  userGesture: true,
  params: params === undefined ? undefined : JSON.stringify(params),
});
const decode = (method: string, params?: unknown, chainId = 1) => decodeWalletCall(call(method, params), HOST, chainId, NOW);
const flagIds = (d: ReturnType<typeof decode>) => d.flags.map((f) => f.id);

describe("decodeWalletCall: connect, chain, reads", () => {
  it("eth_requestAccounts is a connect", () => {
    const d = decode("eth_requestAccounts", []);
    expect(d.kind).toBe("connect");
    expect(isNoteworthy(d)).toBe(true);
  });

  it("wallet_switchEthereumChain is a chain request", () => {
    const d = decode("wallet_switchEthereumChain", [{ chainId: "0x89" }]);
    expect(d.kind).toBe("chain");
    expect(d.fields).toContainEqual({ label: "Chain ID", value: "137" });
  });

  it("read methods are not noteworthy", () => {
    const d = decode("eth_chainId", []);
    expect(d.kind).toBe("read");
    expect(isNoteworthy(d)).toBe(false);
  });

  it("missing or malformed params do not throw", () => {
    expect(decodeWalletCall({ method: "eth_sendTransaction", atMs: 0, userGesture: false, params: "{not json" }, HOST, 1, NOW).kind).toBe("transaction");
    expect(decode("personal_sign").kind).toBe("message");
  });
});

describe("decodeWalletCall: transactions", () => {
  it("flags an unlimited approve and names the approved spender", () => {
    const data = `0x095ea7b3${word(SPENDER)}${"f".repeat(64)}`;
    const d = decode("eth_sendTransaction", [{ from: USER, to: TOKEN, data }]);
    expect(d.kind).toBe("transaction");
    expect(flagIds(d)).toContain("unlimited-approval");
    expect(d.counterparties).toContainEqual({ role: "approved spender", address: toChecksumAddress(SPENDER) });
    expect(d.summary).toContain("unlimited");
  });

  it("does not flag a bounded approve", () => {
    const data = `0x095ea7b3${word(SPENDER)}${word("3e8")}`;
    const d = decode("eth_sendTransaction", [{ to: TOKEN, data }]);
    expect(flagIds(d)).not.toContain("unlimited-approval");
  });

  it("flags setApprovalForAll(operator, true)", () => {
    const data = `0xa22cb465${word(SPENDER)}${word("1")}`;
    const d = decode("eth_sendTransaction", [{ to: TOKEN, data }]);
    expect(flagIds(d)).toContain("approval-for-all");
    expect(d.counterparties[0]).toMatchObject({ role: "operator for all NFTs" });
  });

  it("does not flag setApprovalForAll(operator, false)", () => {
    const data = `0xa22cb465${word(SPENDER)}${word("0")}`;
    expect(flagIds(decode("eth_sendTransaction", [{ to: TOKEN, data }]))).not.toContain("approval-for-all");
  });

  it("flags unknown functions and contract creation", () => {
    expect(flagIds(decode("eth_sendTransaction", [{ to: TOKEN, data: "0xdeadbeef" }]))).toContain("unknown-function");
    expect(flagIds(decode("eth_sendTransaction", [{ data: "0xdeadbeef" }]))).toContain("contract-creation");
  });
});

describe("decodeWalletCall: personal_sign", () => {
  it("treats a 32-byte hash as blind signing", () => {
    const d = decode("personal_sign", [`0x${"ab".repeat(32)}`, USER]);
    expect(d.kind).toBe("blind-hash");
    expect(flagIds(d)).toContain("opaque-message");
  });

  const siwe = (over: { domain?: string; nonce?: string | null; expiry?: boolean } = {}) =>
    [
      `${over.domain ?? HOST} wants you to sign in with your Ethereum account:`,
      USER,
      "",
      "Sign in to Example",
      "",
      `URI: https://${HOST}`,
      "Version: 1",
      "Chain ID: 1",
      ...(over.nonce === null ? [] : [`Nonce: ${over.nonce ?? "a1b2c3d4e5f6"}`]),
      "Issued At: 2023-11-14T22:13:20.000Z",
      ...(over.expiry === false ? [] : ["Expiration Time: 2023-11-14T22:23:20.000Z"]),
    ].join("\n");
  const hex = (s: string) => `0x${Buffer.from(s, "utf8").toString("hex")}`;

  it("a proper SIWE message for the page host has no flags", () => {
    const d = decode("personal_sign", [hex(siwe()), USER]);
    expect(d.kind).toBe("message");
    expect(d.summary).toContain(HOST);
    expect(d.flags).toEqual([]);
  });

  it("accepts plain-text (non-hex) messages too", () => {
    expect(decode("personal_sign", [siwe(), USER]).flags).toEqual([]);
  });

  it("flags a different domain", () => {
    expect(flagIds(decode("personal_sign", [hex(siwe({ domain: "evil.example.net" })), USER]))).toContain("siwe-domain-mismatch");
  });

  it("flags a missing nonce", () => {
    expect(flagIds(decode("personal_sign", [hex(siwe({ nonce: null })), USER]))).toContain("siwe-no-nonce");
  });

  it("flags a missing expiry", () => {
    expect(flagIds(decode("personal_sign", [hex(siwe({ expiry: false })), USER]))).toContain("siwe-no-expiry");
  });

  it("a plain text message is just a message", () => {
    const d = decode("personal_sign", [hex("hello"), USER]);
    expect(d.kind).toBe("message");
    expect(d.flags).toEqual([]);
  });
});

describe("decodeWalletCall: typed data", () => {
  const permit = (domain: Record<string, unknown>) => ({
    types: {},
    primaryType: "Permit",
    domain,
    message: { owner: USER, spender: SPENDER, value: MAX_UINT256.toString(), nonce: "0", deadline: MAX_UINT256.toString() },
  });

  it("EIP-2612 permit with max value and no chainId", () => {
    const d = decode("eth_signTypedData_v4", [USER, JSON.stringify(permit({ name: "Token", version: "1", verifyingContract: TOKEN }))]);
    expect(d.kind).toBe("typed-data");
    expect(flagIds(d)).toEqual(expect.arrayContaining(["offchain-approval", "no-chain-id", "unlimited-approval", "long-lived"]));
    expect(d.counterparties).toContainEqual({ role: "permit spender", address: toChecksumAddress(SPENDER) });
  });

  it("accepts the typed data as an object, not only a string", () => {
    const d = decode("eth_signTypedData_v4", [USER, permit({ name: "Token", chainId: 1, verifyingContract: TOKEN })]);
    expect(flagIds(d)).toContain("offchain-approval");
    expect(flagIds(d)).not.toContain("no-chain-id");
  });

  it("flags a chainId that differs from the connected chain", () => {
    const d = decode("eth_signTypedData_v4", [USER, JSON.stringify(permit({ name: "Token", chainId: 137, verifyingContract: TOKEN }))], 1);
    expect(flagIds(d)).toContain("chain-mismatch");
    expect(flagIds(d)).not.toContain("no-chain-id");
  });

  it("no mismatch when chain ids agree", () => {
    const d = decode("eth_signTypedData_v4", [USER, JSON.stringify(permit({ name: "Token", chainId: 137, verifyingContract: TOKEN }))], 137);
    expect(flagIds(d)).not.toContain("chain-mismatch");
  });

  it("unparseable typed data yields a summary and no throw", () => {
    const d = decode("eth_signTypedData_v4", [USER, "garbage"]);
    expect(d.kind).toBe("typed-data");
    expect(d.summary).toMatch(/could not parse/);
  });
});

describe("decodeWalletCall: eth_sign", () => {
  it("flags eth_sign", () => {
    const d = decode("eth_sign", [USER, `0x${"cd".repeat(32)}`]);
    expect(flagIds(d)).toContain("eth-sign");
    expect(d.kind).toBe("blind-hash");
  });
});

describe("detectChain", () => {
  it("an explicit chain switch wins over RPC host hints", () => {
    const r = detectChain([call("wallet_switchEthereumChain", [{ chainId: "0x89" }])], [{ method: "eth_call", endpointHost: "base-rpc.example.org" }]);
    expect(r.chainId).toBe(137);
    expect(r.reason).toMatch(/switch/);
  });

  it("falls back to RPC host hints", () => {
    const r = detectChain([], [{ method: "eth_call", endpointHost: "base-mainnet.example.org" }]);
    expect(r.chainId).toBe(8453);
    expect(r.reason).toContain("base-mainnet.example.org");
  });

  it("defaults to Ethereum with a reason", () => {
    const r = detectChain([call("eth_requestAccounts", [])], []);
    expect(r.chainId).toBe(1);
    expect(r.reason).toMatch(/assumed/);
  });

  it("ignores switches to unknown chains and malformed params", () => {
    expect(detectChain([call("wallet_switchEthereumChain", [{ chainId: "0x1234567" }])], []).chainId).toBe(1);
    expect(detectChain([{ method: "wallet_switchEthereumChain", atMs: 0, userGesture: false, params: "{" }], []).chainId).toBe(1);
  });
});
