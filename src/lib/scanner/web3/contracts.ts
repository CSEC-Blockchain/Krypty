import type { Asset, ContractFact, Controller, DecodedRequest, RpcCall } from "../types";
import { safeFetch, safeJsonPost } from "../safety/safe-fetch";
import { ZERO_ADDRESS, hasValidChecksum, isAddress, labelFor, toChecksumAddress } from "./abi";
import { SYNTHETIC_ACCOUNT } from "./decode";
import { rpcUrlFor } from "./chains";

/* -------------------------------------------------------------- candidates */

export type Candidate = { address: string; origin: ContractFact["origin"]; sources: string[] };

export const CONTRACT_LIMITS = { maxAddresses: 8, maxFromBundle: 4, concurrency: 3, stageBudgetMs: 15_000, requestTimeoutMs: 6_000 } as const;

const IGNORED = new Set([ZERO_ADDRESS, SYNTHETIC_ACCOUNT, "0xeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee", "0x000000000000000000000000000000000000dead"]);

/**
 * Picks the addresses worth checking, strongest evidence first:
 * 1. addresses in wallet requests (spenders, operators, recipients, call targets),
 * 2. targets of the JSON-RPC calls the page tried to make,
 * 3. checksummed addresses hard-coded in the JavaScript bundles (most frequent first).
 */
export function collectCandidates(decoded: DecodedRequest[], rpcCalls: RpcCall[], assets: Asset[]): Candidate[] {
  const map = new Map<string, Candidate>();
  const add = (address: string, origin: Candidate["origin"], source: string) => {
    const key = address.toLowerCase();
    if (IGNORED.has(key)) return;
    const existing = map.get(key);
    if (existing) {
      if (!existing.sources.includes(source)) existing.sources.push(source);
      return;
    }
    map.set(key, { address: toChecksumAddress(address), origin, sources: [source] });
  };
  for (const d of decoded) {
    for (const c of d.counterparties) add(c.address, "wallet", `wallet request ${d.method}: ${c.role}`);
    const to = d.fields.find((f) => /(^|· )To$/.test(f.label))?.value.match(/0x[0-9a-fA-F]{40}/)?.[0];
    if (to) add(to, "wallet", `wallet request ${d.method}: called contract`);
    const verifying = d.fields.find((f) => f.label === "Verifying contract")?.value.match(/0x[0-9a-fA-F]{40}/)?.[0];
    if (verifying) add(verifying, "wallet", `wallet request ${d.method}: EIP-712 verifying contract`);
  }
  for (const r of rpcCalls) if (r.to && isAddress(r.to)) add(r.to, "rpc", `RPC ${r.method} via ${r.endpointHost}`);

  const counts = new Map<string, { address: string; n: number; url: string }>();
  for (const a of assets) {
    for (const m of a.body.matchAll(/(?<![0-9a-fA-Fx])0x[0-9a-fA-F]{40}(?![0-9a-fA-F])/g)) {
      const address = m[0];
      if (!hasValidChecksum(address)) continue;
      const k = address.toLowerCase();
      const cur = counts.get(k) ?? { address, n: 0, url: a.url.split("#")[0]! };
      cur.n++;
      counts.set(k, cur);
    }
  }
  [...counts.values()]
    .filter((c) => !map.has(c.address.toLowerCase()))
    .sort((a, b) => b.n - a.n)
    .slice(0, CONTRACT_LIMITS.maxFromBundle)
    .forEach((c) => add(c.address, "bundle", `hard-coded in ${c.url} (${c.n}×)`));

  return [...map.values()].slice(0, CONTRACT_LIMITS.maxAddresses);
}

/* -------------------------------------------------------------- transport */

export type Transport = {
  rpc(chainId: number, method: string, params: unknown[]): Promise<unknown>;
  /** Sourcify verification for one address. */
  sourcify(chainId: number, address: string): Promise<{ status: "verified" | "partial" | "unverified"; name?: string }>;
  /** Optional Etherscan v2 lookup (only when ETHERSCAN_API_KEY is set). */
  etherscan?: (chainId: number, address: string) => Promise<{ verified: boolean; name?: string }>;
};

export function defaultTransport(signal?: AbortSignal): Transport {
  let id = 0;
  const t: Transport = {
    async rpc(chainId, method, params) {
      const url = rpcUrlFor(chainId);
      if (!url) throw new Error(`no RPC endpoint configured for chain ${chainId}`);
      const res = await safeJsonPost(url, { jsonrpc: "2.0", id: ++id, method, params }, { signal, timeoutMs: CONTRACT_LIMITS.requestTimeoutMs });
      if (res.status !== 200) throw new Error(`RPC HTTP ${res.status}`);
      const body = JSON.parse(res.body.toString("utf8")) as { result?: unknown; error?: { message?: string } };
      if (body.error) throw new Error(`RPC error: ${String(body.error.message ?? "unknown").slice(0, 120)}`);
      return body.result;
    },
    async sourcify(chainId, address) {
      const base = process.env.KRYPTY_SOURCIFY_URL || "https://sourcify.dev/server";
      const res = await safeFetch(`${base}/v2/contract/${chainId}/${address}?fields=compilation`, { signal, timeoutMs: CONTRACT_LIMITS.requestTimeoutMs, maxRedirects: 2 });
      if (res.status === 404) return { status: "unverified" };
      if (res.status !== 200) throw new Error(`Sourcify HTTP ${res.status}`);
      const body = JSON.parse(res.body.toString("utf8")) as { match?: string | null; compilation?: { name?: string } };
      if (!body.match) return { status: "unverified" };
      return { status: body.match === "exact_match" ? "verified" : "partial", name: body.compilation?.name };
    },
  };
  const key = process.env.ETHERSCAN_API_KEY;
  if (key) {
    t.etherscan = async (chainId, address) => {
      const res = await safeFetch(
        `https://api.etherscan.io/v2/api?chainid=${chainId}&module=contract&action=getsourcecode&address=${address}&apikey=${encodeURIComponent(key)}`,
        { signal, timeoutMs: CONTRACT_LIMITS.requestTimeoutMs, maxRedirects: 0 },
      );
      const body = JSON.parse(res.body.toString("utf8")) as { status?: string; result?: { SourceCode?: string; ContractName?: string }[] };
      if (body.status !== "1" || !Array.isArray(body.result)) throw new Error("Etherscan lookup failed");
      const r = body.result[0];
      return { verified: !!r?.SourceCode, name: r?.ContractName || undefined };
    };
  }
  return t;
}

/* -------------------------------------------------------------- lookups */

const SLOTS = {
  implementation: "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc",
  admin: "0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103",
  beacon: "0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50",
};
const SEL = { owner: "0x8da5cb5b", getThreshold: "0xe75235b8", getOwners: "0xa0e67e2b", implementation: "0x5c60da1b" };

function wordToAddress(word: unknown): string | null {
  if (typeof word !== "string" || !/^0x[0-9a-fA-F]{64}$/.test(word)) return null;
  const a = `0x${word.slice(26)}`;
  return /^0x0{40}$/.test(a) ? null : toChecksumAddress(a);
}

async function call(t: Transport, chainId: number, to: string, data: string): Promise<string | null> {
  try {
    const r = await t.rpc(chainId, "eth_call", [{ to, data }, "latest"]);
    return typeof r === "string" ? r : null;
  } catch {
    return null; // reverts / unsupported functions are normal here
  }
}

async function hasCode(t: Transport, chainId: number, address: string): Promise<boolean> {
  const code = await t.rpc(chainId, "eth_getCode", [address, "latest"]);
  return typeof code === "string" && code !== "0x" && code.length > 2;
}

/** Who controls an admin/owner address: a single key, a Safe multisig (n of m), or some other contract. */
export async function classifyController(t: Transport, chainId: number, address: string, depth = 0): Promise<Controller> {
  try {
    if (!(await hasCode(t, chainId, address))) return { type: "eoa" };
    const threshold = await call(t, chainId, address, SEL.getThreshold);
    const owners = await call(t, chainId, address, SEL.getOwners);
    if (threshold && /^0x[0-9a-fA-F]{64}$/.test(threshold) && owners && owners.length >= 130) {
      const count = Number(BigInt(`0x${owners.slice(66, 130)}`));
      return { type: "safe", threshold: Number(BigInt(threshold)), owners: count };
    }
    // A ProxyAdmin-style contract: follow its owner one level.
    if (depth === 0) {
      const owner = wordToAddress(await call(t, chainId, address, SEL.owner));
      if (owner) return classifyController(t, chainId, owner, depth + 1);
    }
    return { type: "contract" };
  } catch {
    return { type: "unknown" };
  }
}

async function verification(t: Transport, chainId: number, address: string, errors: string[]): Promise<ContractFact["verification"]> {
  const by: string[] = [];
  let status: ContractFact["verification"]["status"] = "unknown";
  let name: string | undefined;
  try {
    const s = await t.sourcify(chainId, address);
    by.push("Sourcify");
    status = s.status;
    name = s.name;
  } catch (e) {
    errors.push(`Sourcify: ${(e as Error).message.slice(0, 100)}`);
  }
  if (status !== "verified" && t.etherscan) {
    try {
      const e = await t.etherscan(chainId, address);
      by.push("Etherscan");
      if (e.verified) {
        status = "verified";
        name ??= e.name;
      } else if (status === "unknown") status = "unverified";
    } catch (e) {
      errors.push(`Etherscan: ${(e as Error).message.slice(0, 100)}`);
    }
  }
  return { status, by, name };
}

export async function inspectContract(t: Transport, chainId: number, c: Candidate): Promise<ContractFact> {
  const fact: ContractFact = {
    address: c.address,
    label: labelFor(c.address),
    chainId,
    sources: c.sources,
    origin: c.origin,
    isContract: null,
    verification: { status: "unknown", by: [] },
    errors: [],
  };
  try {
    fact.isContract = await hasCode(t, chainId, c.address);
  } catch (e) {
    fact.errors.push(`eth_getCode: ${(e as Error).message.slice(0, 100)}`);
    return fact;
  }
  if (!fact.isContract) return fact;

  fact.verification = await verification(t, chainId, c.address, fact.errors);

  const slot = async (s: string) => {
    try {
      return wordToAddress(await t.rpc(chainId, "eth_getStorageAt", [c.address, s, "latest"]));
    } catch {
      return null;
    }
  };
  const [impl, admin, beacon] = await Promise.all([slot(SLOTS.implementation), slot(SLOTS.admin), slot(SLOTS.beacon)]);
  if (impl || beacon) {
    const implementation = impl ?? wordToAddress(await call(t, chainId, beacon!, SEL.implementation)) ?? undefined;
    fact.proxy = { standard: impl ? "EIP-1967" : "EIP-1967 beacon", implementation, admin: admin ?? undefined };
    if (implementation) fact.proxy.implementationVerification = (await verification(t, chainId, implementation, fact.errors)).status;
    // Transparent proxies keep the admin in the slot; UUPS proxies are upgraded by the owner.
    const controllerAddress = admin ?? (beacon ? wordToAddress(await call(t, chainId, beacon, SEL.owner)) : null);
    if (controllerAddress) {
      fact.proxy.admin ??= controllerAddress;
      fact.proxy.adminController = await classifyController(t, chainId, controllerAddress);
    }
  }
  const owner = wordToAddress(await call(t, chainId, c.address, SEL.owner));
  if (owner) {
    fact.owner = owner;
    fact.ownerController = await classifyController(t, chainId, owner);
    if (fact.proxy && !fact.proxy.adminController) {
      // UUPS: no admin slot, upgrades are authorised by the owner.
      fact.proxy.admin = owner;
      fact.proxy.adminController = fact.ownerController;
    }
  }
  return fact;
}

/** Looks up every candidate, bounded in time and concurrency. Never throws. */
export async function lookupContracts(
  candidates: Candidate[],
  chainId: number,
  transport: Transport,
  budgetMs: number = CONTRACT_LIMITS.stageBudgetMs,
): Promise<{ contracts: ContractFact[]; status: "done" | "partial" | "skipped"; notes: string[] }> {
  const notes: string[] = [];
  if (!candidates.length) return { contracts: [], status: "skipped", notes: ["No contract addresses were observed in wallet requests, RPC calls or bundles."] };
  if (!rpcUrlFor(chainId)) return { contracts: [], status: "skipped", notes: [`No RPC endpoint is configured for chain ${chainId}.`] };
  const results: ContractFact[] = [];
  const queue = [...candidates];
  const deadline = Date.now() + budgetMs;
  let timedOut = false;
  async function worker() {
    while (queue.length) {
      if (Date.now() > deadline) {
        timedOut = true;
        return;
      }
      const c = queue.shift()!;
      const remaining = Math.max(1, deadline - Date.now());
      const fact = await Promise.race([
        inspectContract(transport, chainId, c),
        new Promise<ContractFact>((r) =>
          setTimeout(() => r({ address: c.address, label: labelFor(c.address), chainId, sources: c.sources, origin: c.origin, isContract: null, verification: { status: "unknown", by: [] }, errors: ["lookup timed out"] }), remaining),
        ),
      ]);
      results.push(fact);
    }
  }
  await Promise.all(Array.from({ length: CONTRACT_LIMITS.concurrency }, worker));
  if (timedOut || queue.length) notes.push(`Contract lookups hit the ${budgetMs / 1000}s budget; ${queue.length} address(es) were not checked.`);
  const failed = results.filter((r) => r.isContract === null).length;
  if (failed) notes.push(`${failed} address(es) could not be read from the chain (RPC unavailable or timed out).`);
  if (!transportHasEtherscan(transport)) notes.push("Verification was checked on Sourcify only (set ETHERSCAN_API_KEY to also check Etherscan). Some contracts are verified only on Etherscan.");
  const order = { wallet: 0, rpc: 1, bundle: 2 };
  results.sort((a, b) => order[a.origin] - order[b.origin]);
  return { contracts: results, status: timedOut || failed ? "partial" : "done", notes };
}

function transportHasEtherscan(t: Transport) {
  return typeof t.etherscan === "function";
}
