/**
 * Redaction for secret material. Raw secret values must never reach reports, logs or the UI.
 * We keep a short prefix (which identifies the credential type, e.g. "AKIA", "sk_live_")
 * plus a fingerprint so identical secrets can be correlated without revealing them.
 */
import { createHash } from "node:crypto";

export function fingerprint(value: string): string {
  return createHash("sha256").update(value).digest("hex").slice(0, 10);
}

export function redactSecret(value: string, keepPrefix = 4): string {
  if (value.length <= 8) return `${"•".repeat(value.length)} [sha256:${fingerprint(value)}]`;
  const prefix = value.slice(0, Math.min(keepPrefix, Math.floor(value.length / 4)));
  const suffix = value.length >= 24 ? value.slice(-2) : "";
  return `${prefix}${"•".repeat(Math.min(16, value.length - prefix.length - suffix.length))}${suffix} [len ${value.length}, sha256:${fingerprint(value)}]`;
}

/** Replaces every occurrence of `secret` in `text` with its redacted form. */
export function redactIn(text: string, secret: string, keepPrefix = 4): string {
  if (!secret) return text;
  return text.split(secret).join(redactSecret(secret, keepPrefix));
}

/**
 * Returns a single-line code excerpt around `index`. Every value in `secrets` (all secrets
 * detected in the asset, not just this finding's) is redacted BEFORE whitespace is collapsed,
 * so neighbouring and multi-line secrets can never leak through the context window.
 */
export function excerpt(body: string, index: number, matchLength: number, secrets: string | string[] = [], keepPrefix = 4, radius = 60): string {
  const list = (Array.isArray(secrets) ? secrets : [secrets]).filter(Boolean).sort((a, b) => b.length - a.length);
  let start = Math.max(0, index - radius);
  let end = Math.min(body.length, index + matchLength + radius);
  // Expand the window so no secret occurrence is cut in half at an edge (a fragment would escape redaction).
  for (let changed = true; changed; ) {
    changed = false;
    for (const s of list) {
      for (let at = body.indexOf(s, Math.max(0, start - s.length)); at !== -1 && at < end; at = body.indexOf(s, at + 1)) {
        if (at < start) {
          start = at;
          changed = true;
        }
        if (at + s.length > end) {
          end = at + s.length;
          changed = true;
        }
      }
    }
  }
  let snippet = body.slice(start, end);
  for (const s of list) snippet = redactIn(snippet, s, keepPrefix);
  snippet = scrubTokens(snippet).replace(/\s+/g, " ").trim();
  return `${start > 0 ? "…" : ""}${snippet}${end < body.length ? "…" : ""}`;
}

/** Line number (1-based) for a character offset. */
export function lineOf(body: string, index: number): number {
  let line = 1;
  for (let i = 0; i < index && i < body.length; i++) if (body.charCodeAt(i) === 10) line++;
  return line;
}

/** Generic last-resort scrubber for anything that looks like a long secret token. */
export function scrubTokens(text: string): string {
  return text
    .replace(/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g, "[REDACTED PRIVATE KEY]")
    .replace(/\b(0x)?[a-fA-F0-9]{64}\b/g, (m) => (new Set(m.replace(/^0x/, "")).size > 6 ? redactSecret(m, m.startsWith("0x") ? 4 : 2) : m))
    .replace(/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g, (m) => redactSecret(m, 6));
}
