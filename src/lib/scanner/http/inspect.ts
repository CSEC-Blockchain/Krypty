import { safeFetch, type SafeResponse } from "../safety/safe-fetch";
import { validateUrl } from "../safety/url-validate";
import { LIMITS } from "../limits";
import type { Asset, ScanContext } from "../types";

export function isTextual(contentType: string | undefined): boolean {
  const ct = (contentType ?? "").toLowerCase();
  return ct === "" || /text\/|javascript|ecmascript|json|xml|html/.test(ct);
}

/** Fetches the target document, following (and re-validating) redirects. */
export async function inspectHttp(target: URL, signal: AbortSignal): Promise<{ res: SafeResponse; http: ScanContext["http"] }> {
  const res = await safeFetch(target, { signal });
  const http: ScanContext["http"] = {
    status: res.status,
    headers: res.headers,
    setCookies: res.setCookies,
    redirects: res.redirects,
    remoteAddress: res.remoteAddress,
  };
  // For HTTPS targets, check whether the plain-HTTP variant upgrades to HTTPS.
  if (target.protocol === "https:") {
    const variant = new URL(target.href);
    variant.protocol = "http:";
    try {
      validateUrl(variant);
      const v = await safeFetch(variant, { signal, maxRedirects: 0, method: "GET", timeoutMs: 5000, maxBytes: 64 * 1024 });
      http.httpVariant = { status: v.status, location: v.headers["location"] };
    } catch (e) {
      http.httpVariant = { status: null, error: (e as Error).message.slice(0, 200) };
    }
  }
  return { res, http };
}

const SCRIPT_TAG = /<script\b([^>]*)>([\s\S]*?)<\/script\s*>/gi;
const SRC_ATTR = /\bsrc\s*=\s*["']?([^"'\s>]+)/i;
const TYPE_ATTR = /\btype\s*=\s*["']?([^"'\s>]+)/i;

/** Extracts external script URLs and inline script bodies from HTML (static, no execution). */
export function extractScripts(html: string, base: URL): { external: string[]; inline: string[] } {
  const external: string[] = [];
  const inline: string[] = [];
  for (const m of html.matchAll(SCRIPT_TAG)) {
    const attrs = m[1] ?? "";
    const body = m[2] ?? "";
    const type = TYPE_ATTR.exec(attrs)?.[1]?.toLowerCase();
    if (type && !/javascript|module|ecmascript|^text\/babel$/.test(type)) continue; // JSON, templates, etc.
    const src = SRC_ATTR.exec(attrs)?.[1];
    if (src) {
      try {
        const u = new URL(src, base);
        if (u.protocol === "http:" || u.protocol === "https:") external.push(u.href);
      } catch {
        /* ignore */
      }
    } else if (body.trim()) {
      inline.push(body);
    }
  }
  return { external: [...new Set(external)], inline };
}

/** Bounded-concurrency map. */
export async function mapLimit<T, R>(items: T[], limit: number, fn: (item: T) => Promise<R>): Promise<R[]> {
  const out: R[] = new Array(items.length);
  let next = 0;
  const workers = Array.from({ length: Math.min(limit, items.length) }, async () => {
    while (next < items.length) {
      const i = next++;
      out[i] = await fn(items[i]!);
    }
  });
  await Promise.all(workers);
  return out;
}

/**
 * Static asset collection (no JavaScript execution). Always runs, and is the only
 * collection path if the browser is unavailable.
 */
export async function collectStaticAssets(html: string, base: URL, signal: AbortSignal, already: Set<string>): Promise<{ assets: Asset[]; errors: string[] }> {
  const { external, inline } = extractScripts(html, base);
  const assets: Asset[] = inline.map((body, i) => ({
    url: `${base.href}#inline-script-${i + 1}`,
    kind: "inline-script",
    body,
    bytes: Buffer.byteLength(body),
    truncated: false,
  }));
  const errors: string[] = [];
  const todo = external.filter((u) => !already.has(u)).slice(0, LIMITS.maxAssets);
  const fetched = await mapLimit(todo, LIMITS.maxConcurrentRequests, async (u) => {
    try {
      const r = await safeFetch(u, { signal });
      if (r.status >= 400 || !isTextual(r.headers["content-type"])) return null;
      const body = r.body.toString("utf8");
      return { url: r.url, kind: "script" as const, body, bytes: r.body.length, truncated: r.truncated };
    } catch (e) {
      errors.push(`${u}: ${(e as Error).message.slice(0, 160)}`);
      return null;
    }
  });
  for (const a of fetched) if (a) assets.push(a);
  return { assets, errors };
}
