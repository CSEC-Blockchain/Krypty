import type { Asset, ScanContext } from "@/lib/scanner/types";

type Overrides = Partial<Omit<ScanContext, "http" | "wallet" | "target" | "finalUrl" | "web3">> & {
  web3?: Partial<ScanContext["web3"]>;
  target?: string | URL;
  finalUrl?: string | URL;
  http?: Partial<ScanContext["http"]>;
  wallet?: Partial<ScanContext["wallet"]>;
};

const toUrl = (u: string | URL) => (typeof u === "string" ? new URL(u) : u);

/** Minimal valid ScanContext for https://dapp.example.com/ with empty headers and no assets. */
export function makeCtx(overrides: Overrides = {}): ScanContext {
  const { http, wallet, target, finalUrl, web3, ...rest } = overrides;
  const t = toUrl(target ?? "https://dapp.example.com/");
  const f = toUrl(finalUrl ?? target ?? "https://dapp.example.com/");
  return {
    target: t,
    finalUrl: f,
    http: { status: 200, headers: {}, setCookies: [], redirects: [], remoteAddress: null, ...http },
    documentHtml: "",
    assets: [],
    requests: [],
    wallet: { probeInstalled: true, calls: [], ...wallet },
    browserUsed: false,
    web3: {
      chainId: 1,
      chainName: "Ethereum",
      chainReason: "no chain signal was observed, so Ethereum mainnet was assumed",
      interaction: [],
      decodedRequests: [],
      rpcCalls: [],
      contracts: [],
      contractLookup: "skipped",
      notes: [],
      ...web3,
    },
    ...rest,
  };
}

export function asset(url: string, body: string, kind: Asset["kind"] = "script"): Asset {
  return { url, kind, body, bytes: body.length, truncated: false };
}

/** Convenience: context with a single script asset. */
export function ctxWithScript(body: string, overrides: Overrides = {}): ScanContext {
  return makeCtx({ assets: [asset("https://dapp.example.com/app.js", body)], ...overrides });
}
