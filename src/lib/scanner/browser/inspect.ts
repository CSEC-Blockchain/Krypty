import type { Browser, Route } from "playwright-core";
import { safeFetch } from "../safety/safe-fetch";
import { validateUrl } from "../safety/url-validate";
import { LIMITS } from "../limits";
import { isTextual } from "../http/inspect";
import type { Asset, ObservedRequest, RpcCall, WalletCall } from "../types";
import { SYNTHETIC_ACCOUNT } from "../web3/decode";

export type BrowserResult = {
  documentHtml: string | null;
  renderedHtml: string;
  assets: Asset[];
  requests: ObservedRequest[];
  walletCalls: WalletCall[];
  rpcCalls: RpcCall[];
  /** Bounded UI interactions performed (connect-wallet clicks). */
  interaction: string[];
  inlineScripts: string[];
};

/**
 * A passive EIP-1193 provider stub. It records every wallet request (method, parameters and
 * whether a user gesture was active) so Krypty can decode what the page would ask a user to
 * sign. When the page asks to connect, it hands over a clearly synthetic account that has no
 * key. It REJECTS every signing or state-changing request (code 4001) and never signs anything.
 */
const WALLET_PROBE = `(() => {
  const SYNTHETIC = '${SYNTHETIC_ACCOUNT}';
  const calls = [];
  const t0 = performance.now();
  const listeners = {};
  let connected = false;
  const emit = (ev, v) => (listeners[ev] || []).forEach((fn) => { try { fn(v); } catch (e) {} });
  const snapshot = (p) => { try { const s = JSON.stringify(p === undefined ? [] : p); return s.length > 8000 ? s.slice(0, 8000) : s; } catch (e) { return undefined; } };
  const provider = {
    isKryptyProbe: true,
    isMetaMask: true,
    request: (args) => {
      const method = String(args && args.method || 'unknown').slice(0, 64);
      if (calls.length < 200) calls.push({ method, atMs: Math.round(performance.now() - t0), userGesture: !!(navigator.userActivation && navigator.userActivation.isActive), params: snapshot(args && args.params) });
      if (method === 'eth_chainId') return Promise.resolve('0x1');
      if (method === 'net_version') return Promise.resolve('1');
      if (method === 'eth_accounts') return Promise.resolve(connected ? [SYNTHETIC] : []);
      if (method === 'eth_requestAccounts' || method === 'enable') {
        connected = true;
        setTimeout(() => { emit('connect', { chainId: '0x1' }); emit('accountsChanged', [SYNTHETIC]); }, 0);
        return Promise.resolve([SYNTHETIC]);
      }
      if (method === 'wallet_requestPermissions') { connected = true; return Promise.resolve([{ parentCapability: 'eth_accounts' }]); }
      if (method === 'eth_getBalance') return Promise.resolve('0x0');
      if (method === 'eth_blockNumber') return Promise.resolve('0x1');
      return Promise.reject(Object.assign(new Error('Krypty probe: request rejected (no wallet actions are performed)'), { code: 4001 }));
    },
    on: (ev, fn) => { (listeners[ev] = listeners[ev] || []).push(fn); return provider; },
    removeListener: () => provider,
    enable: () => provider.request({ method: 'eth_requestAccounts' }),
    send: (m, p) => provider.request(typeof m === 'string' ? { method: m, params: p } : m),
    sendAsync: (p, cb) => provider.request(p).then((r) => cb(null, { id: p && p.id, jsonrpc: '2.0', result: r }), (e) => cb(e)),
  };
  Object.defineProperty(window, 'ethereum', { value: provider, configurable: false, writable: false });
  Object.defineProperty(window, '__kryptyWalletCalls', { value: calls, configurable: false, writable: false });
  // EIP-6963 discovery, so modern wallet pickers list the probe.
  const info = Object.freeze({ uuid: '00000000-0000-4000-8000-4b7279707479', name: 'Krypty probe (synthetic)', icon: 'data:image/svg+xml,%3Csvg xmlns=%22http://www.w3.org/2000/svg%22/%3E', rdns: 'app.krypty.probe' });
  const announce = () => window.dispatchEvent(new CustomEvent('eip6963:announceProvider', { detail: Object.freeze({ info, provider }) }));
  window.addEventListener('eip6963:requestProvider', announce);
  announce();
})();`;

/** Extracts method / target / selector from a JSON-RPC body the page tried to POST. The body is never sent. */
export function parseRpcBody(body: string | null, endpoint: string): RpcCall[] {
  if (!body || body.length > 200_000) return [];
  let parsed: unknown;
  try {
    parsed = JSON.parse(body);
  } catch {
    return [];
  }
  const items = Array.isArray(parsed) ? parsed : [parsed];
  let host = "";
  try {
    host = new URL(endpoint).host;
  } catch {
    return [];
  }
  const out: RpcCall[] = [];
  for (const it of items.slice(0, 50)) {
    if (!it || typeof it !== "object") continue;
    const { jsonrpc, method, params } = it as { jsonrpc?: unknown; method?: unknown; params?: unknown };
    if (jsonrpc !== "2.0" || typeof method !== "string") continue;
    const first = Array.isArray(params) ? (params[0] as { to?: unknown; data?: unknown; input?: unknown } | undefined) : undefined;
    const to = typeof first?.to === "string" && /^0x[0-9a-fA-F]{40}$/.test(first.to) ? first.to : undefined;
    const data = typeof first?.data === "string" ? first.data : typeof first?.input === "string" ? first.input : undefined;
    out.push({ method: method.slice(0, 64), to, selector: data && /^0x[0-9a-fA-F]{8}/.test(data) ? data.slice(0, 10).toLowerCase() : undefined, endpointHost: host });
  }
  return out;
}

const CONNECT_LABEL = /^\s*(connect(\s+(a\s+|your\s+)?wallet)?|connect\s+to\s+wallet|sign\s+in\s+with\s+(ethereum|wallet)|log\s*in\s+with\s+wallet)\s*$/i;
const WALLET_OPTION = /^(metamask|browser\s+wallet|injected(\s+wallet)?|krypty\s+probe.*|ethereum\s+wallet|web3\s+wallet)$/i;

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

/**
 * Reaches the wallet flow the way a user would, within tight bounds: at most one click on a
 * visible "Connect wallet" control and one click on an injected-wallet option in the picker that
 * opens. Clicks run inside the same sandbox: every request they trigger is still intercepted and
 * only GET/HEAD requests are ever sent, so no form, transaction or signature leaves the browser.
 */
async function exploreWalletFlow(page: import("playwright-core").Page, interaction: string[], signal: AbortSignal) {
  if (signal.aborted) return;
  const clickFirst = async (re: RegExp, what: string) => {
    for (const role of ["button", "link"] as const) {
      const loc = page.getByRole(role, { name: re }).first();
      if (await loc.isVisible({ timeout: 300 }).catch(() => false)) {
        // Never click a control that would submit a form: that would be a form submission, which Krypty does not do.
        const submits = await loc
          .evaluate((el) => {
            const form = (el as HTMLButtonElement).form ?? el.closest("form");
            if (!form || el.tagName === "A") return false;
            const type = (el.getAttribute("type") || (el.tagName === "BUTTON" ? "submit" : "")).toLowerCase();
            return type === "submit" || type === "image";
          }, undefined, { timeout: 500 })
          .catch(() => true);
        if (submits) {
          interaction.push(`Skipped ${role} matching ${what}: it would submit a form`);
          return false;
        }
        const label = ((await loc.innerText({ timeout: 500 }).catch(() => "")) || what).trim().slice(0, 60);
        const ok = await loc.click({ timeout: 2_000, noWaitAfter: true }).then(() => true, () => false);
        if (ok) interaction.push(`Clicked ${role} "${label}" (${what})`);
        return ok;
      }
    }
    return false;
  };
  try {
    if (!(await clickFirst(CONNECT_LABEL, "connect-wallet control"))) return;
    await page.waitForTimeout(1_200);
    if (await clickFirst(WALLET_OPTION, "injected-wallet option")) await page.waitForTimeout(1_200);
    await page.waitForTimeout(LIMITS.settleMs);
  } catch {
    /* exploration is best-effort; the static and load-time results still stand */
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
  const rpcCalls: RpcCall[] = [];
  const interaction: string[] = [];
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
        // JSON-RPC reads tell us which contracts the page uses. Parse the body locally; never send it.
        if (req.method() === "POST" && rpcCalls.length < 200) rpcCalls.push(...parseRpcBody(req.postData(), url).slice(0, 200 - rpcCalls.length));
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
    await exploreWalletFlow(page, interaction, signal);

    const renderedHtml = (await page.content()).slice(0, LIMITS.maxResponseBytes);
    const walletCalls = await page
      .evaluate(() => (window as unknown as { __kryptyWalletCalls?: WalletCall[] }).__kryptyWalletCalls?.slice(0, 200) ?? [])
      .catch(() => [] as WalletCall[]);
    const inlineScripts = await page
      .evaluate(() => Array.from(document.querySelectorAll("script:not([src])")).map((s) => (s.textContent ?? "").slice(0, 200_000)))
      .catch(() => [] as string[]);
    return { documentHtml, renderedHtml, assets, requests, walletCalls, rpcCalls, interaction, inlineScripts: inlineScripts.filter((s) => s.trim()) };
  } finally {
    await context.close().catch(() => {});
  }
}
