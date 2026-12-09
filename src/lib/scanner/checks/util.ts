import type { Asset, ScanContext } from "../types";
import { lineOf } from "../redact";

export type Match = { asset: Asset; index: number; match: RegExpExecArray; location: string };

/** Code assets (scripts + inline scripts + the HTML document). */
export function codeAssets(ctx: ScanContext): Asset[] {
  return ctx.assets;
}

export function findAll(assets: Asset[], re: RegExp, limitPerAsset = 20): Match[] {
  const out: Match[] = [];
  const flags = re.flags.includes("g") ? re.flags : `${re.flags}g`;
  for (const asset of assets) {
    const rx = new RegExp(re.source, flags);
    let m: RegExpExecArray | null;
    let n = 0;
    while ((m = rx.exec(asset.body)) && n < limitPerAsset) {
      out.push({ asset, index: m.index, match: m, location: `${asset.url}:${lineOf(asset.body, m.index)}` });
      n++;
      if (m[0].length === 0) rx.lastIndex++;
    }
  }
  return out;
}

export function snippet(body: string, index: number, length: number, radius = 70): string {
  const start = Math.max(0, index - radius);
  const end = Math.min(body.length, index + length + radius);
  return `${start > 0 ? "…" : ""}${body.slice(start, end).replace(/\s+/g, " ").trim()}${end < body.length ? "…" : ""}`;
}

export function anyAssetMatches(assets: Asset[], re: RegExp): boolean {
  return assets.some((a) => re.test(a.body));
}

export function shannonEntropy(s: string): number {
  const freq = new Map<string, number>();
  for (const ch of s) freq.set(ch, (freq.get(ch) ?? 0) + 1);
  let h = 0;
  for (const n of freq.values()) {
    const p = n / s.length;
    h -= p * Math.log2(p);
  }
  return h;
}

export function registrableHost(host: string): string {
  const parts = host.toLowerCase().split(".");
  return parts.length <= 2 ? host.toLowerCase() : parts.slice(-2).join(".");
}

/** Extract attribute URLs from HTML for the given tags. */
export function htmlResourceUrls(html: string, base: URL): { tag: string; attr: string; url: string; rel?: string }[] {
  const out: { tag: string; attr: string; url: string; rel?: string }[] = [];
  const tagRe = /<(script|link|iframe|img|audio|video|source|embed|object|form)\b([^>]*)>/gi;
  for (const m of html.matchAll(tagRe)) {
    const tag = (m[1] ?? "").toLowerCase();
    const attrs = m[2] ?? "";
    const attrName = tag === "form" ? "action" : tag === "link" ? "href" : tag === "object" ? "data" : "src";
    const v = new RegExp(`\\b${attrName}\\s*=\\s*["']?([^"'\\s>]+)`, "i").exec(attrs)?.[1];
    if (!v) continue;
    const rel = tag === "link" ? /\brel\s*=\s*["']?([^"'>]+)/i.exec(attrs)?.[1]?.toLowerCase() : undefined;
    try {
      out.push({ tag, attr: attrName, url: new URL(v, base).href, rel });
    } catch {
      /* ignore */
    }
  }
  return out;
}

export type CheckFn = (ctx: ScanContext) => import("../types").RawFinding[];
