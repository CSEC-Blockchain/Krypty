import { randomUUID } from "node:crypto";
import { CHECKS, type Asset, type Web3Report, type Scan, type ScanContext, type ScanSummary, type Stage, type StageStatus } from "./types";
import { LIMITS } from "./limits";
import { validateUrl, UnsafeTargetError } from "./safety/url-validate";
import type { RedirectHop } from "./safety/safe-fetch";
import { inspectHttp, collectStaticAssets } from "./http/inspect";
import { inspectInBrowser, type BrowserResult } from "./browser/inspect";
import { CHECK_FNS } from "./checks";
import { normalizeFindings } from "./findings";
import { scoreFindings } from "./scoring";
import { decodeWalletCall } from "./web3/decode";
import { chainName, detectChain } from "./web3/chains";
import { collectCandidates, defaultTransport, lookupContracts } from "./web3/contracts";

/* ------------------------------------------------------------------ store */

type Store = { scans: Map<string, Scan>; running: number };
const g = globalThis as unknown as { __kryptyStore?: Store };
const store: Store = (g.__kryptyStore ??= { scans: new Map(), running: 0 });

export function getScan(id: string): Scan | undefined {
  return store.scans.get(id);
}

export function listScans(): ScanSummary[] {
  return [...store.scans.values()]
    .sort((a, b) => b.createdAt - a.createdAt)
    .map((s) => ({
      id: s.id,
      target: s.target,
      status: s.status,
      createdAt: s.createdAt,
      finishedAt: s.finishedAt,
      error: s.error,
      risk: s.risk,
      findingCount: s.findings.length,
    }));
}

function evict() {
  while (store.scans.size > LIMITS.maxStoredScans) {
    const oldest = [...store.scans.values()].filter((s) => s.status === "completed" || s.status === "failed").sort((a, b) => a.createdAt - b.createdAt)[0];
    if (!oldest) break;
    store.scans.delete(oldest.id);
  }
}

/* ------------------------------------------------------------- lifecycle */

const STAGES: { id: string; label: string }[] = [
  { id: "validate", label: "Validate target & destination policy" },
  { id: "http", label: "HTTP inspection (headers, redirects, TLS)" },
  { id: "browser", label: "Sandboxed browser inspection" },
  { id: "assets", label: "Collect HTML & JavaScript assets" },
  { id: "contracts", label: "Read-only contract lookups" },
  { id: "checks", label: "Run security checks" },
  { id: "report", label: "Score & build report" },
];

export class ScanRejectedError extends Error {}

/** Validates the target and registers a scan record (does not start it). */
export function createScan(rawUrl: string): { scan: Scan; url: URL } {
  const url = validateUrl(rawUrl); // syntactic + IP-literal policy; DNS policy enforced at connect time
  if (store.running >= LIMITS.maxConcurrentScans) {
    throw new ScanRejectedError(`Scanner busy: at most ${LIMITS.maxConcurrentScans} concurrent scans. Try again shortly.`);
  }
  const scan: Scan = {
    id: randomUUID(),
    target: url.href,
    status: "queued",
    createdAt: Date.now(),
    stages: STAGES.map((s) => ({ ...s, status: "pending" as StageStatus })),
    checksCompleted: [],
    findings: [],
  };
  store.scans.set(scan.id, scan);
  evict();
  return { scan, url };
}

/** Runs a created scan to completion, tracking server-wide concurrency. */
export async function executeScan(scan: Scan, url: URL): Promise<Scan> {
  store.running++;
  try {
    return await runScan(scan, url);
  } finally {
    store.running--;
  }
}

/** Validates and starts a scan in the background (long-lived servers / CLI). */
export function startScan(rawUrl: string): Scan {
  const { scan, url } = createScan(rawUrl);
  void executeScan(scan, url);
  return scan;
}

function stage(scan: Scan, id: string): Stage {
  return scan.stages.find((s) => s.id === id)!;
}
function begin(scan: Scan, id: string, detail?: string) {
  Object.assign(stage(scan, id), { status: "running", startedAt: Date.now(), detail });
}
function end(scan: Scan, id: string, status: StageStatus, detail?: string) {
  Object.assign(stage(scan, id), { status, endedAt: Date.now(), ...(detail !== undefined ? { detail } : {}) });
}

export async function runScan(scan: Scan, url: URL): Promise<Scan> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), LIMITS.scanDurationMs);
  const { signal } = controller;
  const limitations: string[] = [];
  scan.status = "running";
  scan.startedAt = Date.now();
  try {
    begin(scan, "validate");
    end(scan, "validate", "done", `${url.protocol.replace(":", "").toUpperCase()} · ${url.host}`);

    // --- HTTP
    begin(scan, "http", "Fetching document with DNS-pinned, redirect-validated client");
    const { res, http } = await inspectHttp(url, signal);
    const finalUrl = new URL(res.url);
    const documentHtml = res.body.toString("utf8");
    end(scan, "http", "done", `HTTP ${res.status} · ${res.redirects.length} redirect(s) · ${(res.body.length / 1024).toFixed(1)} KB${res.truncated ? " (truncated)" : ""}`);
    if (res.status >= 400) limitations.push(`Target returned HTTP ${res.status}; content-based checks may be incomplete.`);

    // --- Browser
    begin(scan, "browser", "Rendering in isolated Chromium; every request re-validated");
    let browser: BrowserResult | null = null;
    try {
      browser = await inspectInBrowser(finalUrl, signal);
      const blocked = browser.requests.filter((r) => r.outcome === "blocked").length;
      end(scan, "browser", "done", `${browser.requests.length} requests observed · ${blocked} blocked · ${browser.walletCalls.length} wallet calls`);
    } catch (e) {
      if (signal.aborted) throw new Error(`Scan exceeded ${LIMITS.scanDurationMs / 1000}s budget`);
      const msg = (e as Error).message.split("\n")[0]!.slice(0, 200);
      limitations.push(`Browser inspection unavailable (${msg}); fell back to static HTTP analysis — runtime wallet behaviour was not observed.`);
      end(scan, "browser", "skipped", `Fallback to static analysis: ${msg}`);
    }

    // --- Assets
    begin(scan, "assets");
    const assets: Asset[] = [{ url: finalUrl.href, kind: "document", body: documentHtml, bytes: res.body.length, truncated: res.truncated }];
    const seen = new Set<string>([finalUrl.href]);
    let total = res.body.length;
    const push = (a: Asset) => {
      if (seen.has(a.url) || assets.length >= LIMITS.maxAssets || total + a.bytes > LIMITS.maxTotalAssetBytes) return;
      seen.add(a.url);
      total += a.bytes;
      assets.push(a);
    };
    browser?.assets.forEach(push);
    // Rendered inline scripts that already appear verbatim in the served HTML are analysed via the document asset.
    browser?.inlineScripts.filter((body) => !documentHtml.includes(body.trim())).forEach((body, i) => push({ url: `${finalUrl.href}#rendered-inline-${i + 1}`, kind: "inline-script", body, bytes: Buffer.byteLength(body), truncated: false }));
    const stat = await collectStaticAssets(documentHtml, finalUrl, signal, seen);
    // Static inline scripts are already analysed as part of the document asset.
    stat.assets.filter((a) => a.kind !== "inline-script").forEach(push);
    if (stat.errors.length) limitations.push(`${stat.errors.length} script(s) could not be fetched (e.g. ${stat.errors[0]}).`);
    if (assets.length >= LIMITS.maxAssets) limitations.push(`Asset limit reached (${LIMITS.maxAssets}); remaining assets were not analysed.`);
    end(scan, "assets", "done", `${assets.length} assets · ${(total / 1024).toFixed(1)} KB analysed`);

    // --- Wallet-request decoding and read-only contract lookups
    begin(scan, "contracts", "Decoding wallet requests");
    const walletCalls = browser?.walletCalls ?? [];
    const rpcCalls = browser?.rpcCalls ?? [];
    const chain = detectChain(walletCalls, rpcCalls);
    const decodedRequests = walletCalls.map((c) => decodeWalletCall(c, finalUrl.hostname, chain.chainId));
    const candidates = collectCandidates(decodedRequests, rpcCalls, assets);
    stage(scan, "contracts").detail = `Looking up ${candidates.length} address(es) on ${chainName(chain.chainId)}`;
    const lookup = await lookupContracts(candidates, chain.chainId, defaultTransport(signal));
    const web3: Web3Report = {
      chainId: chain.chainId,
      chainName: chainName(chain.chainId),
      chainReason: chain.reason,
      interaction: browser?.interaction ?? [],
      decodedRequests,
      rpcCalls,
      contracts: lookup.contracts,
      contractLookup: lookup.status,
      notes: lookup.notes,
    };
    limitations.push(...lookup.notes.filter((n) => !n.startsWith("No contract addresses")));
    end(scan, "contracts", lookup.status === "skipped" ? "skipped" : "done", `${decodedRequests.length} wallet request(s) decoded · ${lookup.contracts.length} contract(s) checked on ${web3.chainName}`);
    scan.web3 = web3;

    const ctx: ScanContext = {
      target: url,
      finalUrl,
      http,
      documentHtml,
      renderedHtml: browser?.renderedHtml,
      assets,
      requests: browser?.requests ?? [],
      wallet: { probeInstalled: !!browser, calls: browser?.walletCalls ?? [] },
      browserUsed: !!browser,
      web3,
    };

    // --- Checks
    begin(scan, "checks");
    for (const check of CHECKS) {
      if (signal.aborted) throw new Error(`Scan exceeded ${LIMITS.scanDurationMs / 1000}s budget`);
      stage(scan, "checks").detail = `Running: ${check.name}`;
      try {
        const found = normalizeFindings(check.id, CHECK_FNS[check.id](ctx));
        scan.findings.push(...found);
      } catch (e) {
        limitations.push(`Check "${check.name}" failed: ${(e as Error).message.slice(0, 160)}`);
      }
      scan.checksCompleted.push(check.id);
      // Yield so progress polling can observe each check.
      await new Promise((r) => setTimeout(r, 120));
    }
    end(scan, "checks", "done", `${CHECKS.length} checks · ${scan.findings.length} findings`);

    // --- Report
    begin(scan, "report");
    scan.risk = scoreFindings(scan.findings);
    if (!browser) limitations.push("Wallet runtime probing requires the browser stage.");
    if (browser) limitations.push("To reach the wallet flow Krypty clicks at most one \"Connect wallet\" button and one wallet option. It answers with a synthetic account (0x4b72…0000, never a real wallet) and rejects every signature and transaction request. Flows behind further clicks, forms or logins are not exercised.");
    if (web3.contracts.length) limitations.push(`Contract facts were read on ${web3.chainName} (${web3.chainReason}). If the DApp runs on another network, contract results may not apply.`);
    limitations.push("Passive scan: no payloads, form submissions, transactions or signatures were executed. Backend behaviour is not assessed.");
    scan.metadata = {
      targetHost: url.host,
      finalUrl: finalUrl.href,
      remoteAddress: http.remoteAddress,
      httpStatus: res.status,
      assetsAnalysed: assets.length,
      assetBytes: total,
      requestsObserved: ctx.requests.length,
      requestsBlocked: ctx.requests.filter((r) => r.outcome === "blocked").length,
      browserUsed: !!browser,
      redirectChain: http.redirects,
      limitations,
    };
    end(scan, "report", "done", `Risk ${scan.risk.score}/100 · ${scan.risk.rating}`);
    scan.status = "completed";
  } catch (e) {
    const err = e as Error;
    scan.status = "failed";
    scan.error =
      err instanceof UnsafeTargetError
        ? `Blocked by safety policy: ${err.message}`
        : signal.aborted
          ? `Scan aborted: exceeded the ${LIMITS.scanDurationMs / 1000}s time budget`
          : `Scan failed: ${err.message.split("\n")[0]!.slice(0, 300)}`;
    for (const s of scan.stages) if (s.status === "running") Object.assign(s, { status: "failed", endedAt: Date.now() });
    for (const s of scan.stages) if (s.status === "pending") s.status = "skipped";
    scan.metadata = {
      targetHost: url.host,
      assetsAnalysed: 0,
      assetBytes: 0,
      requestsObserved: 0,
      requestsBlocked: 0,
      browserUsed: false,
      redirectChain: (err as Error & { redirects?: RedirectHop[] }).redirects ?? [],
      limitations,
    };
  } finally {
    clearTimeout(timer);
    scan.finishedAt = Date.now();
  }
  return scan;
}
