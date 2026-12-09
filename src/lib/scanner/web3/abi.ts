import { keccak_256 } from "@noble/hashes/sha3.js";

export const MAX_UINT256 = (1n << 256n) - 1n;
export const MAX_UINT160 = (1n << 160n) - 1n;
export const MAX_UINT48 = (1n << 48n) - 1n;
export const ZERO_ADDRESS = "0x0000000000000000000000000000000000000000";

const ADDRESS_RE = /^0x[0-9a-fA-F]{40}$/;

export function isAddress(v: unknown): v is string {
  return typeof v === "string" && ADDRESS_RE.test(v);
}

/** EIP-55 checksum encoding. */
export function toChecksumAddress(address: string): string {
  const lower = address.toLowerCase().replace(/^0x/, "");
  const hash = Buffer.from(keccak_256(new TextEncoder().encode(lower))).toString("hex");
  let out = "0x";
  for (let i = 0; i < 40; i++) out += parseInt(hash[i]!, 16) >= 8 ? lower[i]!.toUpperCase() : lower[i]!;
  return out;
}

/** True when the address is mixed-case AND a valid EIP-55 checksum: a strong sign it was written deliberately. */
export function hasValidChecksum(address: string): boolean {
  const body = address.slice(2);
  if (body === body.toLowerCase() || body === body.toUpperCase()) return false;
  return toChecksumAddress(address) === address;
}

export function shortAddress(a: string): string {
  return `${a.slice(0, 6)}…${a.slice(-4)}`;
}

/** Well-known contracts, labelled so reports read naturally. Addresses are identical on most EVM chains. */
export const KNOWN_ADDRESSES: Record<string, string> = {
  "0x000000000022d473030f116ddee9f6b43ac78ba3": "Uniswap Permit2",
  "0xca11bde05977b3631167028862be2a173976ca11": "Multicall3",
  "0x00000000000000adc04c56bf30ac9d3c0aaf14dc": "OpenSea Seaport 1.5",
  "0x0000000000000068f116a894984e2db1123eb395": "OpenSea Seaport 1.6",
  "0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2": "WETH (Ethereum)",
  "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48": "USDC (Ethereum)",
  "0xdac17f958d2ee523a2206206994597c13d831ec7": "USDT (Ethereum)",
  "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913": "USDC (Base)",
};

export function labelFor(address: string): string | undefined {
  return KNOWN_ADDRESSES[address.toLowerCase()];
}

/* ------------------------------------------------------------- calldata */

type ArgType = "address" | "uint" | "bool" | "bytes32";
type Signature = { name: string; args: { name: string; type: ArgType }[] };

/** Selectors Krypty decodes. Anything else is reported as an unknown function, never guessed. */
export const SELECTORS: Record<string, Signature> = {
  "0x095ea7b3": { name: "approve", args: [{ name: "spender", type: "address" }, { name: "amount", type: "uint" }] },
  "0x39509351": { name: "increaseAllowance", args: [{ name: "spender", type: "address" }, { name: "addedValue", type: "uint" }] },
  "0xa22cb465": { name: "setApprovalForAll", args: [{ name: "operator", type: "address" }, { name: "approved", type: "bool" }] },
  "0xa9059cbb": { name: "transfer", args: [{ name: "to", type: "address" }, { name: "amount", type: "uint" }] },
  "0x23b872dd": { name: "transferFrom", args: [{ name: "from", type: "address" }, { name: "to", type: "address" }, { name: "amount", type: "uint" }] },
  "0x42842e0e": { name: "safeTransferFrom", args: [{ name: "from", type: "address" }, { name: "to", type: "address" }, { name: "tokenId", type: "uint" }] },
  "0xd505accf": {
    name: "permit",
    args: [
      { name: "owner", type: "address" },
      { name: "spender", type: "address" },
      { name: "value", type: "uint" },
      { name: "deadline", type: "uint" },
    ],
  },
  "0x87517c45": {
    name: "approve (Permit2)",
    args: [
      { name: "token", type: "address" },
      { name: "spender", type: "address" },
      { name: "amount", type: "uint" },
      { name: "expiration", type: "uint" },
    ],
  },
  "0xd0e30db0": { name: "deposit", args: [] },
  "0x2e1a7d4d": { name: "withdraw", args: [{ name: "amount", type: "uint" }] },
  "0xac9650d8": { name: "multicall", args: [] },
  "0x8da5cb5b": { name: "owner", args: [] },
  "0x70a08231": { name: "balanceOf", args: [{ name: "account", type: "address" }] },
  "0xdd62ed3e": { name: "allowance", args: [{ name: "owner", type: "address" }, { name: "spender", type: "address" }] },
};

export type DecodedCall = {
  selector: string;
  name: string | null;
  args: { name: string; type: ArgType; value: string; raw?: bigint }[];
};

export function decodeCalldata(data: unknown): DecodedCall | null {
  if (typeof data !== "string" || !/^0x[0-9a-fA-F]*$/.test(data) || data.length < 10) return null;
  const selector = data.slice(0, 10).toLowerCase();
  const sig = SELECTORS[selector];
  if (!sig) return { selector, name: null, args: [] };
  const body = data.slice(10);
  const args: DecodedCall["args"] = [];
  sig.args.forEach((a, i) => {
    const word = body.slice(i * 64, i * 64 + 64);
    if (word.length < 64) return;
    const n = BigInt(`0x${word}`);
    if (a.type === "address") args.push({ name: a.name, type: a.type, value: toChecksumAddress(`0x${word.slice(24)}`) });
    else if (a.type === "bool") args.push({ name: a.name, type: a.type, value: n === 0n ? "false" : "true" });
    else args.push({ name: a.name, type: a.type, value: n.toString(), raw: n });
  });
  return { selector, name: sig.name, args };
}

/** "Unlimited" in the sense wallets use it: the max value, or anything within 2^255 of it. */
export function isUnlimited(n: bigint, max = MAX_UINT256): boolean {
  return n >= max / 2n;
}

export function parseBig(v: unknown): bigint | null {
  try {
    if (typeof v === "bigint") return v;
    if (typeof v === "number" && Number.isFinite(v)) return BigInt(Math.trunc(v));
    if (typeof v === "string" && /^(0x[0-9a-fA-F]+|\d+)$/.test(v.trim())) return BigInt(v.trim());
  } catch {
    /* fallthrough */
  }
  return null;
}

export function formatAmount(n: bigint, max = MAX_UINT256): string {
  if (isUnlimited(n, max)) return "unlimited";
  return n.toString();
}

export function hexToUtf8(hex: string): string | null {
  if (!/^0x([0-9a-fA-F]{2})*$/.test(hex)) return null;
  const buf = Buffer.from(hex.slice(2), "hex");
  const text = buf.toString("utf8");
  // Reject if it does not round-trip or is mostly non-printable.
  if (Buffer.from(text, "utf8").toString("hex") !== hex.slice(2).toLowerCase()) return null;
  const printable = text.replace(/[\x20-\x7e\n\r\t -￿]/g, "");
  return printable.length > 0 ? null : text;
}
