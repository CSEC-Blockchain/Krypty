import http from "node:http";
import https from "node:https";
import dns from "node:dns";
import net from "node:net";
import zlib from "node:zlib";
import type { LookupFunction } from "node:net";
import { checkIp } from "./ip-policy";
import { validateUrl, UnsafeTargetError } from "./url-validate";
import { isFixtureOrigin } from "./fixture-allowlist";
import { LIMITS } from "../limits";

export type RedirectHop = { url: string; status: number; location: string };

export type SafeResponse = {
  requestedUrl: string;
  url: string;
  status: number;
  headers: Record<string, string>;
  /** Set-Cookie headers with values removed — names and attributes only. */
  setCookies: string[];
  body: Buffer;
  truncated: boolean;
  redirects: RedirectHop[];
  remoteAddress: string | null;
};

export type SafeFetchOptions = {
  method?: "GET" | "HEAD";
  /** 0 = return 3xx responses as-is (the browser follows them through routing again). */
  maxRedirects?: number;
  maxBytes?: number;
  timeoutMs?: number;
  signal?: AbortSignal;
  headers?: Record<string, string>;
};

export const USER_AGENT = "KryptyScanner/0.1 (+authorized application security testing)";

/**
 * DNS lookup that resolves ALL addresses for a host and refuses the connection if ANY
 * of them is prohibited. The socket connects to the exact address that was validated,
 * so a DNS-rebinding answer between "check" and "connect" cannot slip through.
 */
function makeGuardedLookup(allowLoopbackFixture: boolean): LookupFunction {
  return (hostname, options, callback) => {
    dns.lookup(hostname, { all: true, verbatim: true }, (err, addresses) => {
      if (err) return callback(err, "", 0);
      if (!addresses || addresses.length === 0) {
        return callback(new UnsafeTargetError(`No DNS records for ${hostname}`), "", 0);
      }
      for (const a of addresses) {
        const verdict = checkIp(a.address);
        if (!verdict.allowed && !(allowLoopbackFixture && (a.address === "127.0.0.1" || a.address === "::1"))) {
          return callback(new UnsafeTargetError(`Destination blocked: ${hostname} resolves to ${verdict.reason}`), "", 0);
        }
      }
      const chosen = addresses[0]!;
      if (options && (options as { all?: boolean }).all) {
        return (callback as unknown as (e: null, a: dns.LookupAddress[]) => void)(null, [chosen]);
      }
      callback(null, chosen.address, chosen.family);
    });
  };
}

/** Removes cookie values so Krypty never stores session tokens. */
export function sanitizeSetCookie(raw: string): string {
  const [pair, ...attrs] = raw.split(";");
  const name = (pair ?? "").split("=")[0]?.trim() ?? "";
  return [`${name}=<redacted>`, ...attrs.map((a) => a.trim())].join("; ");
}

function decoderFor(encoding: string | undefined): zlib.Gunzip | zlib.Inflate | zlib.BrotliDecompress | null {
  switch ((encoding ?? "").toLowerCase().trim()) {
    case "gzip":
    case "x-gzip":
      return zlib.createGunzip();
    case "deflate":
      return zlib.createInflate();
    case "br":
      return zlib.createBrotliDecompress();
    default:
      return null;
  }
}

const FORBIDDEN_OUTBOUND = new Set(["cookie", "authorization", "proxy-authorization", "host", "connection", "content-length"]);

/** Builds outbound headers. Cookies and credentials are never forwarded. */
function outboundHeaders(extra?: Record<string, string>): Record<string, string> {
  const out: Record<string, string> = {
    "user-agent": USER_AGENT,
    accept: "text/html,application/javascript,text/javascript,*/*;q=0.8",
    "accept-encoding": "gzip, deflate, br",
  };
  for (const [k, v] of Object.entries(extra ?? {})) {
    const key = k.toLowerCase();
    if (FORBIDDEN_OUTBOUND.has(key) || key.startsWith("sec-") || key.startsWith(":")) continue;
    if (key === "accept" || key === "accept-language" || key === "referer") out[key] = v;
  }
  return out;
}

type InternalOptions = Omit<SafeFetchOptions, "method"> & {
  method: "GET" | "HEAD" | "POST";
  maxBytes: number;
  timeoutMs: number;
  /** JSON request body; only used by safeJsonPost. */
  jsonBody?: string;
};

function singleRequest(url: URL, opts: InternalOptions) {
  return new Promise<Omit<SafeResponse, "requestedUrl" | "redirects">>((resolve, reject) => {
    const fixture = isFixtureOrigin(url);
    const host = url.hostname.replace(/^\[|\]$/g, "");
    // IP literals bypass DNS; validate them directly (validateUrl already did, re-check defensively).
    if (net.isIP(host) && !fixture) {
      const verdict = checkIp(host);
      if (!verdict.allowed) return reject(new UnsafeTargetError(`Destination blocked: ${verdict.reason}`));
    }
    const lib = url.protocol === "https:" ? https : http;
    const req = lib.request(
      url,
      {
        method: opts.method,
        lookup: makeGuardedLookup(fixture),
        // Self-signed certificates are accepted ONLY for explicitly allow-listed local fixture origins.
        rejectUnauthorized: !fixture,
        agent: false, // no connection reuse across hosts — every socket goes through the guarded lookup
        headers: opts.jsonBody === undefined
          ? outboundHeaders(opts.headers)
          : { ...outboundHeaders(opts.headers), accept: "application/json", "content-type": "application/json", "content-length": String(Buffer.byteLength(opts.jsonBody)) },
        timeout: opts.timeoutMs,
        signal: opts.signal,
      },
      (res) => {
        const remoteAddress = res.socket?.remoteAddress ?? null;
        // Defence in depth: verify the address we are actually connected to.
        if (remoteAddress && !fixture) {
          const verdict = checkIp(remoteAddress);
          if (!verdict.allowed) {
            res.destroy();
            return reject(new UnsafeTargetError(`Connected address blocked: ${verdict.reason}`));
          }
        }
        const headers: Record<string, string> = {};
        const setCookies: string[] = [];
        for (const [k, v] of Object.entries(res.headers)) {
          if (v === undefined) continue;
          if (k === "set-cookie") {
            for (const c of Array.isArray(v) ? v : [v]) setCookies.push(sanitizeSetCookie(c));
            continue;
          }
          headers[k] = Array.isArray(v) ? v.join(", ") : v;
        }
        const chunks: Buffer[] = [];
        let size = 0;
        let truncated = false;
        let settled = false;
        const decoder = decoderFor(headers["content-encoding"]);
        const stream: NodeJS.ReadableStream = decoder ? res.pipe(decoder) : res;
        const finish = () => {
          if (settled) return;
          settled = true;
          clearTimeout(hardTimer);
          resolve({ url: url.href, status: res.statusCode ?? 0, headers, setCookies, body: Buffer.concat(chunks), truncated, remoteAddress });
        };
        const hardTimer = setTimeout(() => {
          truncated = true;
          res.destroy();
          finish();
        }, opts.timeoutMs);
        stream.on("data", (chunk: Buffer) => {
          if (truncated) return;
          size += chunk.length;
          if (size > opts.maxBytes) {
            truncated = true;
            chunks.push(chunk.subarray(0, Math.max(0, chunk.length - (size - opts.maxBytes))));
            res.destroy();
            decoder?.destroy();
            finish();
            return;
          }
          chunks.push(chunk);
        });
        stream.on("end", finish);
        stream.on("error", (e: Error) => {
          if (truncated) return finish();
          if (settled) return;
          settled = true;
          clearTimeout(hardTimer);
          reject(e);
        });
      },
    );
    req.on("timeout", () => req.destroy(new Error(`Request timed out after ${opts.timeoutMs}ms`)));
    req.on("error", reject);
    if (opts.jsonBody !== undefined) req.write(opts.jsonBody);
    req.end();
  });
}

/**
 * The only way Krypty talks to the network. Validates the URL, pins DNS to validated
 * addresses, re-validates every redirect hop, and bounds time and size.
 */
export async function safeFetch(input: string | URL, options: SafeFetchOptions = {}): Promise<SafeResponse> {
  const opts: InternalOptions = {
    ...options,
    method: options.method ?? "GET",
    maxBytes: options.maxBytes ?? LIMITS.maxResponseBytes,
    timeoutMs: options.timeoutMs ?? LIMITS.requestTimeoutMs,
  };
  const maxRedirects = options.maxRedirects ?? LIMITS.maxRedirects;
  const requested = validateUrl(input);
  const redirects: RedirectHop[] = [];
  let current = requested;
  for (let hop = 0; ; hop++) {
    if (opts.signal?.aborted) throw new Error("Scan aborted");
    const res = await singleRequest(current, opts);
    const location = res.headers["location"];
    if (res.status >= 300 && res.status < 400 && location && maxRedirects > 0) {
      if (hop >= maxRedirects) {
        throw new UnsafeTargetError(`Too many redirects (>${maxRedirects})`);
      }
      let next: URL;
      try {
        next = new URL(location, current);
      } catch {
        throw new UnsafeTargetError(`Invalid redirect location: ${location.slice(0, 200)}`);
      }
      redirects.push({ url: current.href, status: res.status, location: next.href });
      // Re-validate every hop BEFORE following it. Throws for prohibited destinations.
      try {
        current = validateUrl(next);
      } catch (e) {
        const err = new UnsafeTargetError(`Redirect to prohibited destination blocked (${next.href}): ${(e as Error).message}`);
        (err as UnsafeTargetError & { redirects?: RedirectHop[] }).redirects = redirects;
        throw err;
      }
      continue;
    }
    return { ...res, requestedUrl: requested.href, redirects };
  }
}

/**
 * JSON POST for Krypty's own read-only infrastructure calls (public JSON-RPC nodes, Sourcify).
 * Never used for scan targets or on behalf of a scanned page. Same destination policy as
 * safeFetch (DNS pinning, IP policy) and never follows redirects.
 */
export async function safeJsonPost(
  input: string | URL,
  body: unknown,
  options: { timeoutMs?: number; maxBytes?: number; signal?: AbortSignal } = {},
): Promise<SafeResponse> {
  const url = validateUrl(input);
  const res = await singleRequest(url, {
    method: "POST",
    jsonBody: JSON.stringify(body),
    maxBytes: options.maxBytes ?? 512 * 1024,
    timeoutMs: options.timeoutMs ?? 8_000,
    signal: options.signal,
  });
  return { ...res, requestedUrl: url.href, redirects: [] };
}
