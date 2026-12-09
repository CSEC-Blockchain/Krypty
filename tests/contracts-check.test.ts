import { describe, expect, it } from "vitest";
import { checkContracts } from "@/lib/scanner/checks/contracts";
import type { ContractFact, Controller, DecodedRequest } from "@/lib/scanner/types";
import { makeCtx } from "./helpers";

const SPENDER = "0xbad0bad0bad0bad0bad0bad0bad0bad0bad0bad0";
const CONTRACT = "0xc0ffeec0ffeec0ffeec0ffeec0ffeec0ffeec0ff";
const ADMIN = "0x2222222222222222222222222222222222222222";

const fact = (over: Partial<ContractFact> = {}): ContractFact => ({
  address: CONTRACT,
  chainId: 1,
  sources: ["wallet request"],
  origin: "wallet",
  isContract: true,
  verification: { status: "verified", by: ["Sourcify"] },
  errors: [],
  ...over,
});

const request = (address: string, role = "approved spender"): DecodedRequest => ({
  method: "eth_sendTransaction",
  atMs: 1,
  userGesture: true,
  kind: "transaction",
  summary: "Approve a spender.",
  fields: [],
  counterparties: [{ role, address }],
  flags: [],
});

const run = (contracts: ContractFact[], decodedRequests: DecodedRequest[] = [], chainReason?: string) =>
  checkContracts(makeCtx({ web3: { contracts, decodedRequests, ...(chainReason ? { chainReason } : {}) } }));
const find = (fs: ReturnType<typeof run>, id: string) => fs.find((f) => f.ruleId === id);

describe("contracts.spender-not-contract", () => {
  const eoa = fact({ address: SPENDER, isContract: false });

  it("fires when the approved spender has no code", () => {
    const f = find(run([eoa], [request(SPENDER)]), "contracts.spender-not-contract")!;
    expect(f.severity).toBe("High");
    expect(f.classification).toBe("Likely");
    expect(f.affected).toBe(SPENDER);
  });

  it("confidence is Medium when the chain was assumed, High when the page switched chains", () => {
    expect(find(run([eoa], [request(SPENDER)]), "contracts.spender-not-contract")!.confidence).toBe("Medium");
    const explicit = run([eoa], [request(SPENDER)], "the page asked the wallet to switch to chain 1");
    expect(find(explicit, "contracts.spender-not-contract")!.confidence).toBe("High");
  });

  it("does not fire when the spender is a contract", () => {
    expect(find(run([fact({ address: SPENDER, isContract: true })], [request(SPENDER)]), "contracts.spender-not-contract")).toBeUndefined();
  });

  it("does not fire when code presence is unknown or role is not spender/operator", () => {
    expect(find(run([fact({ address: SPENDER, isContract: null })], [request(SPENDER)]), "contracts.spender-not-contract")).toBeUndefined();
    expect(find(run([eoa], [request(SPENDER, "token recipient")]), "contracts.spender-not-contract")).toBeUndefined();
  });

  it("reports an address once even if several requests name it", () => {
    const fs = run([eoa], [request(SPENDER), request(SPENDER.toUpperCase().replace("0X", "0x"))]);
    expect(fs.filter((f) => f.ruleId === "contracts.spender-not-contract")).toHaveLength(1);
  });
});

describe("contracts.unverified", () => {
  const unverified = (by: string[], origin: ContractFact["origin"] = "wallet") => fact({ origin, verification: { status: "unverified", by } });

  it("Sourcify only: Observation / Low confidence", () => {
    const f = find(run([unverified(["Sourcify"])]), "contracts.unverified")!;
    expect(f.classification).toBe("Observation");
    expect(f.confidence).toBe("Low");
  });

  it("Etherscan also checked: Likely / High confidence", () => {
    const f = find(run([unverified(["Sourcify", "Etherscan"])]), "contracts.unverified")!;
    expect(f.classification).toBe("Likely");
    expect(f.confidence).toBe("High");
  });

  it("severity is Medium for wallet origin and Low for bundle", () => {
    expect(find(run([unverified(["Sourcify"], "wallet")]), "contracts.unverified")!.severity).toBe("Medium");
    expect(find(run([unverified(["Sourcify"], "bundle")]), "contracts.unverified")!.severity).toBe("Low");
  });

  it("verified or non-contract addresses are not reported", () => {
    expect(find(run([fact()]), "contracts.unverified")).toBeUndefined();
    expect(find(run([fact({ isContract: false, verification: { status: "unverified", by: ["Sourcify"] } })]), "contracts.unverified")).toBeUndefined();
  });
});

describe("proxy admin and owner", () => {
  const proxy = (adminController: Controller) => ({ standard: "EIP-1967" as const, admin: ADMIN, adminController });

  it("upgradeable-eoa-admin for a single-key admin", () => {
    const f = find(run([fact({ proxy: proxy({ type: "eoa" }) })]), "contracts.upgradeable-eoa-admin")!;
    expect(f.severity).toBe("Medium");
    expect(f.confidence).toBe("High");
  });

  it("upgradeable-safe is Informational and mentions the threshold", () => {
    const f = find(run([fact({ proxy: proxy({ type: "safe", threshold: 2, owners: 3 }) })]), "contracts.upgradeable-safe")!;
    expect(f.severity).toBe("Informational");
    expect(f.title).toContain("2-of-3");
  });

  it("a contract-type admin produces neither proxy finding", () => {
    const fs = run([fact({ proxy: proxy({ type: "contract" }) })]);
    expect(fs.map((f) => f.ruleId)).not.toContain("contracts.upgradeable-eoa-admin");
    expect(fs.map((f) => f.ruleId)).not.toContain("contracts.upgradeable-safe");
  });

  it("owner-eoa fires for wallet and rpc origins", () => {
    const f = find(run([fact({ origin: "rpc", owner: ADMIN, ownerController: { type: "eoa" } })]), "contracts.owner-eoa")!;
    expect(f.severity).toBe("Low");
  });

  it("owner-eoa is not reported for origin bundle", () => {
    expect(find(run([fact({ origin: "bundle", owner: ADMIN, ownerController: { type: "eoa" } })]), "contracts.owner-eoa")).toBeUndefined();
  });

  it("owner-eoa is not duplicated when the owner is also the proxy admin", () => {
    const fs = run([fact({ owner: ADMIN, ownerController: { type: "eoa" }, proxy: proxy({ type: "eoa" }) })]);
    expect(fs.map((f) => f.ruleId)).toContain("contracts.upgradeable-eoa-admin");
    expect(fs.map((f) => f.ruleId)).not.toContain("contracts.owner-eoa");
  });
});

it("produces nothing for an empty web3 report", () => {
  expect(run([])).toEqual([]);
});
