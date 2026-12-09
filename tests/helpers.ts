import type { Asset, ScanContext } from "@/lib/scanner/types";

type Overrides = Partial<Omit<ScanContext, "http" | "wallet" | "target" | "finalUrl">> & {
  target?: string | URL;
  finalUrl?: string | URL;
  http?: Partial<ScanContext["http"]>;
  wallet?: Partial<ScanContext["wallet"]>;
};

const toUrl = (u: string | URL) => (typeof u === "string" ? new URL(u) : u);

/** Minimal valid ScanContext for https://dapp.example.com/ with empty headers and no assets. */
export function makeCtx(overrides: Overrides = {}): ScanContext {
  const { http, wallet, target, finalUrl, ...rest } = overrides;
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
