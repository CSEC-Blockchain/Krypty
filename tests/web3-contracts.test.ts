import { describe, expect, it } from "vitest";
import { toChecksumAddress } from "@/lib/scanner/web3/abi";
import { rpcUrlFor } from "@/lib/scanner/web3/chains";
import { CONTRACT_LIMITS, collectCandidates, lookupContracts, type Transport } from "@/lib/scanner/web3/contracts";
import { SYNTHETIC_ACCOUNT } from "@/lib/scanner/web3/decode";
import type { DecodedRequest, RpcCall } from "@/lib/scanner/types";
import { asset } from "./helpers";

// Obviously synthetic addresses.
const A_WALLET = "0xbad0bad0bad0bad0bad0bad0bad0bad0bad0bad0";
const A_RPC = "0xc0ffeec0ffeec0ffeec0ffeec0ffeec0ffeec0ff";
const ZERO = "0x0000000000000000000000000000000000000000";
const word = (hex: string) => `0x${hex.replace(/^0x/, "").padStart(64, "0")}`;
const ZERO_WORD = word("0");
const addrWord = (a: string) => word(a.toLowerCase());

const decoded = (counterparties: string[]): DecodedRequest => ({
  method: "eth_sendTransaction",
  atMs: 1,
  userGesture: true,
  kind: "transaction",
  summary: "x",
  fields: [],
  counterparties: counterparties.map((address) => ({ role: "approved spender", address })),
  flags: [],
});
const rpc = (to?: string): RpcCall => ({ method: "eth_call", to, endpointHost: "rpc.example.org" });

describe("collectCandidates", () => {
  it("orders wallet before rpc before bundle", () => {
    const { checksum } = fixtures();
    const out = collectCandidates([decoded([A_WALLET])], [rpc(A_RPC)], [asset("https://dapp.example.com/a.js", `const a = "${checksum}";`)]);
    expect(out.map((c) => c.origin)).toEqual(["wallet", "rpc", "bundle"]);
    expect(out[0]!.address.toLowerCase()).toBe(A_WALLET);
  });

  it("ignores the zero address and the synthetic account", () => {
    const out = collectCandidates([decoded([ZERO, SYNTHETIC_ACCOUNT, A_WALLET])], [rpc(ZERO), rpc(SYNTHETIC_ACCOUNT)], []);
    expect(out).toHaveLength(1);
  });

  it("merges sources for the same address and keeps the strongest origin", () => {
    const out = collectCandidates([decoded([A_WALLET])], [rpc(A_WALLET.toUpperCase().replace("0X", "0x"))], []);
    expect(out).toHaveLength(1);
    expect(out[0]!.origin).toBe("wallet");
    expect(out[0]!.sources).toHaveLength(2);
  });

  it("only takes bundle addresses with a valid mixed-case checksum", () => {
    const { checksum } = fixtures();
    const body = `${A_RPC} ${checksum} 0x${"AB".repeat(20)}`;
    const out = collectCandidates([], [], [asset("https://dapp.example.com/a.js", body)]);
    expect(out.map((c) => c.address)).toEqual([checksum]);
  });

  it("respects the bundle and total limits", () => {
    const many = Array.from({ length: 12 }, (_, i) => fixtures(i + 1).checksum);
    const bundleOnly = collectCandidates([], [], [asset("https://dapp.example.com/a.js", many.join(" "))]);
    expect(bundleOnly).toHaveLength(CONTRACT_LIMITS.maxFromBundle);

    const wallets = Array.from({ length: 12 }, (_, i) => `0x${(i + 1).toString(16).padStart(40, "a")}`);
    expect(collectCandidates([decoded(wallets)], [], [])).toHaveLength(CONTRACT_LIMITS.maxAddresses);
  });

  it("ranks bundle addresses by frequency", () => {
    const a = fixtures(1).checksum;
    const b = fixtures(2).checksum;
    const out = collectCandidates([], [], [asset("https://dapp.example.com/a.js", `${a} ${b} ${b} ${b}`)]);
    expect(out[0]!.address).toBe(b);
  });
});

/** A checksummed address derived from an index (synthetic, no key behind it). */
function fixtures(n = 0) {
  const lower = `0x${(0xdead0000 + n).toString(16).padStart(40, "c")}`;
  return { lower, checksum: toChecksumAddress(lower) };
}

/** In-memory chain: code, storage slots and eth_call results keyed by lowercase address. */
type Chain = {
  code: Set<string>;
  storage: Record<string, Record<string, string>>;
  calls: Record<string, Record<string, string>>;
  verified: Record<string, "verified" | "partial" | "unverified">;
};
const IMPL_SLOT = "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc";
const ADMIN_SLOT = "0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103";

function fakeTransport(chain: Partial<Chain>): Transport {
  const c: Chain = { code: new Set(), storage: {}, calls: {}, verified: {}, ...chain };
  return {
    async rpc(_chainId, method, params) {
      if (method === "eth_getCode") return c.code.has((params[0] as string).toLowerCase()) ? "0x6080604052" : "0x";
      if (method === "eth_getStorageAt") return c.storage[(params[0] as string).toLowerCase()]?.[params[1] as string] ?? ZERO_WORD;
      if (method === "eth_call") {
        const { to, data } = params[0] as { to: string; data: string };
        const r = c.calls[to.toLowerCase()]?.[data];
        if (r === undefined) throw new Error("execution reverted");
        return r;
      }
      throw new Error(`unexpected ${method}`);
    },
    async sourcify(_chainId, address) {
      return { status: c.verified[address.toLowerCase()] ?? "unverified" };
    },
  };
}

const cand = (address: string, origin: "wallet" | "rpc" | "bundle" = "wallet") => ({ address, origin, sources: ["test"] });

describe("lookupContracts", () => {
  it("has a default RPC endpoint for Ethereum (tests never use it)", () => {
    expect(rpcUrlFor(1)).toBeTruthy();
  });

  it("empty candidates are skipped", async () => {
    const r = await lookupContracts([], 1, fakeTransport({}));
    expect(r.status).toBe("skipped");
    expect(r.contracts).toEqual([]);
  });

  it("an address without code is not a contract", async () => {
    const r = await lookupContracts([cand(A_WALLET)], 1, fakeTransport({}));
    expect(r.status).toBe("done");
    expect(r.contracts[0]).toMatchObject({ isContract: false });
  });

  it("an unverified contract is reported unverified by Sourcify", async () => {
    const r = await lookupContracts([cand(A_RPC, "rpc")], 1, fakeTransport({ code: new Set([A_RPC]) }));
    const f = r.contracts[0]!;
    expect(f.isContract).toBe(true);
    expect(f.verification).toEqual({ status: "unverified", by: ["Sourcify"], name: undefined });
    expect(f.proxy).toBeUndefined();
    expect(r.notes.join(" ")).toMatch(/Sourcify only/);
  });

  it("EIP-1967 proxy whose admin is an EOA", async () => {
    const IMPL = "0x1111111111111111111111111111111111111111";
    const EOA_ADMIN = "0x2222222222222222222222222222222222222222";
    const r = await lookupContracts(
      [cand(A_RPC)],
      1,
      fakeTransport({
        code: new Set([A_RPC, IMPL]),
        storage: { [A_RPC]: { [IMPL_SLOT]: addrWord(IMPL), [ADMIN_SLOT]: addrWord(EOA_ADMIN) } },
        verified: { [IMPL]: "verified" },
      }),
    );
    const f = r.contracts[0]!;
    expect(f.proxy?.standard).toBe("EIP-1967");
    expect(f.proxy?.implementation?.toLowerCase()).toBe(IMPL);
    expect(f.proxy?.implementationVerification).toBe("verified");
    expect(f.proxy?.adminController).toEqual({ type: "eoa" });
  });

  it("proxy admin that is a Safe is reported as 2-of-3", async () => {
    const IMPL = "0x1111111111111111111111111111111111111111";
    const SAFE = "0x3333333333333333333333333333333333333333";
    const owners = ["0x4444444444444444444444444444444444444444", "0x5555555555555555555555555555555555555555", "0x6666666666666666666666666666666666666666"];
    const getOwners = word("20") + word("3").slice(2) + owners.map((o) => o.slice(2).padStart(64, "0")).join("");
    const r = await lookupContracts(
      [cand(A_RPC)],
      1,
      fakeTransport({
        code: new Set([A_RPC, IMPL, SAFE]),
        storage: { [A_RPC]: { [IMPL_SLOT]: addrWord(IMPL), [ADMIN_SLOT]: addrWord(SAFE) } },
        calls: { [SAFE]: { "0xe75235b8": word("2"), "0xa0e67e2b": getOwners } },
      }),
    );
    expect(r.contracts[0]!.proxy?.adminController).toEqual({ type: "safe", threshold: 2, owners: 3 });
  });

  it("classifies an owner() EOA", async () => {
    const OWNER = "0x7777777777777777777777777777777777777777";
    const r = await lookupContracts([cand(A_RPC)], 1, fakeTransport({ code: new Set([A_RPC]), calls: { [A_RPC]: { "0x8da5cb5b": addrWord(OWNER) } } }));
    expect(r.contracts[0]!.owner?.toLowerCase()).toBe(OWNER);
    expect(r.contracts[0]!.ownerController).toEqual({ type: "eoa" });
  });

  it("sorts results wallet before rpc before bundle", async () => {
    const r = await lookupContracts([cand(A_RPC, "bundle"), cand(A_WALLET, "wallet")], 1, fakeTransport({}));
    expect(r.contracts.map((c) => c.origin)).toEqual(["wallet", "bundle"]);
  });

  it("a hanging transport hits the budget: partial, error recorded, no throw", async () => {
    const hanging: Transport = { rpc: () => new Promise(() => {}), sourcify: () => new Promise(() => {}) };
    const r = await lookupContracts([cand(A_WALLET)], 1, hanging, 50);
    expect(r.status).toBe("partial");
    expect(r.contracts[0]!.isContract).toBeNull();
    expect(r.contracts[0]!.errors.join(" ")).toMatch(/timed out/);
  });

  it("an rpc that always rejects marks the contract unreadable without throwing", async () => {
    const failing: Transport = { rpc: async () => { throw new Error("boom"); }, sourcify: async () => ({ status: "unverified" }) };
    const r = await lookupContracts([cand(A_WALLET)], 1, failing);
    expect(r.status).toBe("partial");
    expect(r.contracts[0]!.errors[0]).toContain("boom");
  });
});
