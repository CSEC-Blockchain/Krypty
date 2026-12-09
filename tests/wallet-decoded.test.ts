import { describe, expect, it } from "vitest";
import { checkWallet } from "@/lib/scanner/checks/wallet";
import type { DecodedRequest } from "@/lib/scanner/types";
import { makeCtx } from "./helpers";

const req = (flagIds: string[], method = "eth_signTypedData_v4"): DecodedRequest => ({
  method,
  atMs: 5,
  userGesture: false,
  kind: "typed-data",
  summary: "Sign something.",
  fields: [{ label: "Primary type", value: "Permit" }],
  counterparties: [],
  flags: flagIds.map((id) => ({ id, text: `flag ${id}` })),
});

const decodedFindings = (requests: DecodedRequest[]) =>
  checkWallet(makeCtx({ web3: { decodedRequests: requests } })).filter((f) => f.ruleId.startsWith("wallet.decoded-"));

describe("wallet.decoded-* findings", () => {
  const MAP: [string, string][] = [
    ["unlimited-approval", "wallet.decoded-unlimited-approval"],
    ["approval-for-all", "wallet.decoded-approval-for-all"],
    ["offchain-approval", "wallet.decoded-offchain-approval"],
    ["opaque-message", "wallet.decoded-blind-signing"],
    ["eth-sign", "wallet.decoded-eth-sign"],
    ["siwe-domain-mismatch", "wallet.decoded-siwe-domain-mismatch"],
    ["siwe-no-nonce", "wallet.decoded-siwe-no-nonce"],
    ["siwe-no-expiry", "wallet.decoded-siwe-no-expiry"],
    ["chain-mismatch", "wallet.decoded-chain-mismatch"],
    ["no-chain-id", "wallet.decoded-typed-data-no-chainid"],
  ];

  it.each(MAP)("flag %s -> %s (Confirmed, High confidence)", (flag, ruleId) => {
    const out = decodedFindings([req([flag])]);
    expect(out.map((f) => f.ruleId)).toEqual([ruleId]);
    expect(out[0]).toMatchObject({ classification: "Confirmed", confidence: "High", affected: "https://dapp.example.com/" });
    expect(out[0]!.evidence[0]!.value).toContain(`flag ${flag}`);
  });

  it("groups one finding per flag type across requests", () => {
    const out = decodedFindings([req(["unlimited-approval", "offchain-approval"]), req(["unlimited-approval"], "eth_sendTransaction"), req(["unlimited-approval"])]);
    expect(out.map((f) => f.ruleId).sort()).toEqual(["wallet.decoded-offchain-approval", "wallet.decoded-unlimited-approval"]);
    const unlimited = out.find((f) => f.ruleId === "wallet.decoded-unlimited-approval")!;
    expect(unlimited.evidence).toHaveLength(3);
  });

  it("caps evidence at five entries", () => {
    const out = decodedFindings(Array.from({ length: 9 }, () => req(["eth-sign"], "eth_sign")));
    expect(out).toHaveLength(1);
    expect(out[0]!.evidence).toHaveLength(5);
  });

  it("ignores flags without a rule (unknown ids, informational flags)", () => {
    expect(decodedFindings([req(["something-new", "unknown-function", "long-lived", "contract-creation"])])).toEqual([]);
  });

  it("produces nothing without decoded requests", () => {
    expect(decodedFindings([])).toEqual([]);
  });
});
