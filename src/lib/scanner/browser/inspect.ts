import type { Browser, Route } from "playwright-core";
import { safeFetch } from "../safety/safe-fetch";
import { validateUrl } from "../safety/url-validate";
import { LIMITS } from "../limits";
import { isTextual } from "../http/inspect";
import type { Asset, ObservedRequest, WalletCall } from "../types";

export type BrowserResult = {
  documentHtml: string | null;
  renderedHtml: string;
  assets: Asset[];
  requests: ObservedRequest[];
  walletCalls: WalletCall[];
  inlineScripts: string[];
};

/**
 * A passive EIP-1193 provider stub. It records which wallet methods the page calls and
 * whether a user gesture was active, and REJECTS every state-changing or signing request
 * (code 4001). It never exposes accounts and never signs anything.
 */
const WALLET_PROBE = `(() => {
  const calls = [];
  const t0 = performance.now();
  const listeners = {};
  const READS = { eth_chainId: '0x1', net_version: '1', eth_accounts: [] };
  const provider = {
    isKryptyProbe: true,
    request: (args) => {
      const method = String(args && args.method || 'unknown').slice(0, 64);
      calls.push({ method, atMs: Math.round(performance.now() - t0), userGesture: !!(navigator.userActivation && navigator.userActivation.isActive) });
      if (Object.prototype.hasOwnProperty.call(READS, method)) return Promise.resolve(READS[method]);
      return Promise.reject(Object.assign(new Error('Krypty probe: request rejected (no wallet actions are performed)'), { code: 4001 }));
    },
    on: (ev, fn) => { (listeners[ev] = listeners[ev] || []).push(fn); return provider; },
    removeListener: () => provider,
    enable: () => provider.request({ method: 'eth_requestAccounts' }),
    send: (m) => provider.request(typeof m === 'string' ? { method: m } : m),
    sendAsync: (p, cb) => provider.request(p).then((r) => cb(null, { result: r }), (e) => cb(e)),
  };
  Object.defineProperty(window, 'ethereum', { value: provider, configurable: false, writable: false });
  Object.defineProperty(window, '__kryptyWalletCalls', { value: calls, configurable: false, writable: false });
})();`;

let browserPromise: Promise<Browser> | null = null;

const HARDENING_ARGS = [
  // Fail closed: every request is fulfilled via route interception. Anything that
  // escapes interception (preconnect, DNS prefetch, etc.) hits a dead proxy.
  "--proxy-server=http://127.0.0.1:9",
  "--proxy-bypass-list=<-loopback>",
  "--dns-prefetch-disable",
  "--disable-background-networking",
  "--no-pings",
  "--disable-sync",
  "--disable-extensions",
  "--disable-component-update",
  "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
  "--webrtc-ip-handling-policy=disable_non_proxied_udp",
];

const isServerless = () => !!(process.env.VERCEL || process.env.AWS_LAMBDA_FUNCTION_NAME);

async function getBrowser(): Promise<Browser> {
  if (browserPromise) {
    const existing = await browserPromise.catch(() => null);
    if (existing?.isConnected()) return existing;
    browserPromise = null;
  }
  browserPromise = (async () => {
    const { chromium } = await import("playwright-core");
    if (isServerless() && !process.env.KRYPTY_CHROMIUM_PATH) {
      // Serverless (Vercel/Lambda): use the brotli-packed Chromium build that runs without system libraries.
      const sparticuz = (await import("@sparticuz/chromium")).default;
      return chromium.launch({
        headless: true,
        executablePath: await sparticuz.executablePath(),
        args: [...sparticuz.args, ...HARDENING_ARGS],
      });
    }
    return chromium.launch({ headless: true, executablePath: process.env.KRYPTY_CHROMIUM_PATH || undefined, args: HARDENING_ARGS });
  })().catch((e) => {
    browserPromise = null;
    throw e;
  });
  return browserPromise;
}

const STRIP_RESPONSE_HEADERS = new Set(["content-encoding", "content-length", "transfer-encoding", "connection", "set-cookie", "alt-svc"]);

class Semaphore {
  private queue: (() => void)[] = [];
  constructor(private slots: number) {}
  async acquire() {
    if (this.slots > 0) {
      this.slots--;
      return;
    }
    await new Promise<void>((r) => this.queue.push(r));
  }
  release() {
    const next = this.queue.shift();
    if (next) next();
    else this.slots++;
  }
}

export async function inspectInBrowser(target: URL, signal: AbortSignal): Promise<BrowserResult> {
  const browser = await getBrowser();
  const context = await browser.newContext({
    javaScriptEnabled: true,
    serviceWorkers: "block",
    acceptDownloads: false,
    permissions: [],
    userAgent: "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130 Safari/537.36 KryptyScanner/0.1",
    viewport: { width: 1280, height: 800 },
  });
  const requests: ObservedRequest[] = [];
  const assets: Asset[] = [];
  let assetBytes = 0;
  let documentHtml: string | null = null;
  let count = 0;
  const sem = new Semaphore(LIMITS.maxConcurrentRequests);

  try {
    await context.addInitScript(WALLET_PROBE);
    await context.routeWebSocket(/.*/, (ws) => {
      requests.push({ url: ws.url(), method: "WS", resourceType: "websocket", status: null, outcome: "blocked", reason: "WebSockets are not opened by the scanner" });
      void ws.close({ code: 1008, reason: "blocked by Krypty" });
    });
    await context.route("**/*", async (route: Route) => {
      const req = route.request();
      const url = req.url();
      const record: ObservedRequest = { url: url.slice(0, 500), method: req.method(), resourceType: req.resourceType(), status: null, outcome: "blocked" };
      requests.push(record);
      if (signal.aborted) return route.abort("aborted");
      if (++count > LIMITS.maxBrowserRequests) {
        record.reason = "request budget exhausted";
        return route.abort("blockedbyclient");
      }
      if (req.method() !== "GET" && req.method() !== "HEAD") {
        record.reason = `${req.method()} requests are never sent (passive scan)`;
        return route.abort("blockedbyclient");
      }
      try {
        validateUrl(url);
      } catch (e) {
        record.reason = (e as Error).message;
        return route.abort("blockedbyclient");
      }
      await sem.acquire();
      try {
        const headers = await req.allHeaders().catch(() => ({}) as Record<string, string>);
        const res = await safeFetch(url, {
          method: req.method() as "GET" | "HEAD",
          maxRedirects: 0, // the browser re-requests the Location, which comes back through this route
          signal,
          headers: { accept: headers["accept"] ?? "*/*", "accept-language": headers["accept-language"] ?? "en-US" },
        });
        record.status = res.status;
        record.outcome = "fulfilled";
        const ct = res.headers["content-type"];
        const isScript = req.resourceType() === "script" || /javascript|ecmascript/.test(ct ?? "");
        if (req.isNavigationRequest() && req.frame() === route.request().frame() && documentHtml === null && res.status < 300) {
          documentHtml = res.body.toString("utf8");
        }
        if (isScript && res.status < 300 && isTextual(ct) && assets.length < LIMITS.maxAssets && assetBytes + res.body.length <= LIMITS.maxTotalAssetBytes) {
          assetBytes += res.body.length;
          assets.push({ url, kind: "script", body: res.body.toString("utf8"), bytes: res.body.length, truncated: res.truncated });
        }
        if (res.truncated) {
          record.reason = "response exceeded size limit; truncated";
        }
        const outHeaders: Record<string, string> = {};
        for (const [k, v] of Object.entries(res.headers)) if (!STRIP_RESPONSE_HEADERS.has(k)) outHeaders[k] = v;
        await route.fulfill({ status: res.status || 502, headers: outHeaders, body: res.body });
      } catch (e) {
        record.outcome = (e as Error).name === "UnsafeTargetError" ? "blocked" : "failed";
        record.reason = (e as Error).message.slice(0, 200);
        await route.abort(record.outcome === "blocked" ? "blockedbyclient" : "failed").catch(() => {});
      } finally {
        sem.release();
      }
    });

    const page = await context.newPage();
    page.on("dialog", (d) => void d.dismiss().catch(() => {}));
    page.on("popup", (p) => void p.close().catch(() => {}));
    await page.goto(target.href, { waitUntil: "load", timeout: LIMITS.navigationTimeoutMs });
    await page.waitForTimeout(LIMITS.settleMs);

    const renderedHtml = (await page.content()).slice(0, LIMITS.maxResponseBytes);
    const walletCalls = await page
      .evaluate(() => (window as unknown as { __kryptyWalletCalls?: WalletCall[] }).__kryptyWalletCalls?.slice(0, 200) ?? [])
      .catch(() => [] as WalletCall[]);
    const inlineScripts = await page
      .evaluate(() => Array.from(document.querySelectorAll("script:not([src])")).map((s) => (s.textContent ?? "").slice(0, 200_000)))
      .catch(() => [] as string[]);
    return { documentHtml, renderedHtml, assets, requests, walletCalls, inlineScripts: inlineScripts.filter((s) => s.trim()) };
  } finally {
    await context.close().catch(() => {});
  }
}
