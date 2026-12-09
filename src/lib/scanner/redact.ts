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

/** Returns a single-line code excerpt around `index`, with the secret redacted. */
export function excerpt(body: string, index: number, matchLength: number, secret?: string, keepPrefix = 4, radius = 60): string {
  const start = Math.max(0, index - radius);
  const end = Math.min(body.length, index + matchLength + radius);
  let snippet = body.slice(start, end).replace(/\s+/g, " ").trim();
  if (secret) snippet = redactIn(snippet, secret, keepPrefix);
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
