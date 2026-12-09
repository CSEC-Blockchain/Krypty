import net from "node:net";
import { z } from "zod";
import { checkIp } from "./ip-policy";
import { isFixtureOrigin } from "./fixture-allowlist";
import { LIMITS } from "../limits";

export class UnsafeTargetError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "UnsafeTargetError";
  }
}

const BLOCKED_HOST_SUFFIXES = [
  ".localhost",
  ".local",
  ".internal",
  ".intranet",
  ".lan",
  ".home",
  ".corp",
  ".home.arpa",
  ".in-addr.arpa",
  ".ip6.arpa",
];
const BLOCKED_HOSTS = new Set(["localhost", "metadata", "metadata.google.internal", "instance-data"]);

export const scanRequestSchema = z.object({
  url: z.string().trim().min(1, "URL is required").max(2048, "URL is too long"),
  authorized: z.literal(true, { message: "You must confirm you are authorized to test this target" }),
});

/**
 * Syntactic + policy validation of a URL (no DNS). Used for the scan target and for
 * every redirect hop / subresource. DNS-level validation happens in safe-fetch at connect time.
 */
export function validateUrl(input: string | URL): URL {
  let url: URL;
  try {
    url = typeof input === "string" ? new URL(input) : new URL(input.href);
  } catch {
    throw new UnsafeTargetError("Not a valid absolute URL");
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    throw new UnsafeTargetError(`Protocol ${url.protocol} is not allowed (HTTP/HTTPS only)`);
  }
  if (url.username || url.password) {
    throw new UnsafeTargetError("URLs with embedded credentials are not allowed");
  }
  const fixture = isFixtureOrigin(url);
  const port = url.port ? Number(url.port) : url.protocol === "https:" ? 443 : 80;
  if (!fixture && !LIMITS.allowedPorts.has(port)) {
    throw new UnsafeTargetError(`Port ${port} is not allowed`);
  }

  const host = url.hostname.toLowerCase().replace(/\.$/, "");
  const bare = host.replace(/^\[|\]$/g, "");
  if (net.isIP(bare)) {
    if (!fixture) {
      const verdict = checkIp(bare);
      if (!verdict.allowed) throw new UnsafeTargetError(`Destination blocked: ${verdict.reason}`);
    }
    return url;
  }
  if (!host || BLOCKED_HOSTS.has(host) || BLOCKED_HOST_SUFFIXES.some((s) => host.endsWith(s))) {
    throw new UnsafeTargetError(`Hostname "${host}" refers to a local or internal destination`);
  }
  if (!host.includes(".")) {
    throw new UnsafeTargetError(`Single-label hostname "${host}" is not allowed`);
  }
  if (!/^[a-z0-9.-]+$/.test(host)) {
    throw new UnsafeTargetError("Hostname contains unsupported characters");
  }
  return url;
}

/** Normalises user input: adds https:// if no scheme was given. */
export function normalizeTargetInput(raw: string): string {
  const trimmed = raw.trim();
  if (/^[a-z][a-z0-9+.-]*:/i.test(trimmed)) return trimmed;
  return `https://${trimmed}`;
}
