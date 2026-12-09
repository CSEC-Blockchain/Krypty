import type { RpcCall, WalletCall } from "../types";
import { parseBig } from "./abi";

/** Free public JSON-RPC endpoints (no key). Override per chain with KRYPTY_RPC_<chainId>. */
export const CHAINS: Record<number, { name: string; rpc: string; explorer: string }> = {
  1: { name: "Ethereum", rpc: "https://ethereum-rpc.publicnode.com", explorer: "https://etherscan.io" },
  8453: { name: "Base", rpc: "https://base-rpc.publicnode.com", explorer: "https://basescan.org" },
  10: { name: "OP Mainnet", rpc: "https://optimism-rpc.publicnode.com", explorer: "https://optimistic.etherscan.io" },
  42161: { name: "Arbitrum One", rpc: "https://arbitrum-one-rpc.publicnode.com", explorer: "https://arbiscan.io" },
  137: { name: "Polygon", rpc: "https://polygon-bor-rpc.publicnode.com", explorer: "https://polygonscan.com" },
  56: { name: "BNB Smart Chain", rpc: "https://bsc-rpc.publicnode.com", explorer: "https://bscscan.com" },
  11155111: { name: "Sepolia", rpc: "https://ethereum-sepolia-rpc.publicnode.com", explorer: "https://sepolia.etherscan.io" },
};

export function chainName(id: number): string {
  return CHAINS[id]?.name ?? `chain ${id}`;
}

export function rpcUrlFor(id: number): string | null {
  return process.env[`KRYPTY_RPC_${id}`] || CHAINS[id]?.rpc || null;
}

const HOST_HINTS: [RegExp, number][] = [
  [/sepolia/i, 11155111],
  [/base/i, 8453],
  [/arb(itrum)?/i, 42161],
  [/optimism|(^|[.-])op[.-]/i, 10],
  [/polygon|matic/i, 137],
  [/bsc|bnb|binance/i, 56],
  [/mainnet|ethereum|(^|[.-])eth[.-]/i, 1],
];

/** Which chain the DApp works on: an explicit chain switch wins, then the RPC hosts it called, then Ethereum. */
export function detectChain(calls: WalletCall[], rpcCalls: RpcCall[]): { chainId: number; reason: string } {
  for (const c of calls) {
    if (c.method !== "wallet_switchEthereumChain" && c.method !== "wallet_addEthereumChain") continue;
    try {
      const p = JSON.parse(c.params ?? "[]") as { chainId?: string }[];
      const id = parseBig(p[0]?.chainId);
      if (id !== null && CHAINS[Number(id)]) return { chainId: Number(id), reason: `the page asked the wallet to switch to chain ${id}` };
    } catch {
      /* ignore malformed params */
    }
  }
  const hosts = [...new Set(rpcCalls.map((r) => r.endpointHost))];
  for (const host of hosts) {
    for (const [re, id] of HOST_HINTS) if (re.test(host)) return { chainId: id, reason: `the page calls the RPC node ${host}` };
  }
  return { chainId: 1, reason: "no chain signal was observed, so Ethereum mainnet was assumed" };
}
