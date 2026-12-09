/**
 * Dev-only escape hatch so the local demo fixtures (which live on 127.0.0.1) can be scanned.
 *
 * KRYPTY_FIXTURE_ORIGINS is a comma-separated list of exact origins, e.g.
 *   KRYPTY_FIXTURE_ORIGINS=http://127.0.0.1:8101,http://127.0.0.1:8102
 *
 * Only loopback IP-literal origins are accepted, matching is exact (scheme+host+port),
 * and the variable is ignored entirely when NODE_ENV=production unless
 * KRYPTY_ALLOW_FIXTURES_IN_PRODUCTION=1 is also set (used only for the local `next start` demo).
 */
export function fixtureOrigins(): Set<string> {
  const raw = process.env.KRYPTY_FIXTURE_ORIGINS;
  if (!raw) return new Set();
  if (process.env.NODE_ENV === "production" && process.env.KRYPTY_ALLOW_FIXTURES_IN_PRODUCTION !== "1") {
    return new Set();
  }
  const out = new Set<string>();
  for (const part of raw.split(",")) {
    try {
      const u = new URL(part.trim());
      if ((u.protocol === "http:" || u.protocol === "https:") && (u.hostname === "127.0.0.1" || u.hostname === "[::1]")) {
        out.add(u.origin);
      }
    } catch {
      /* ignore malformed entries */
    }
  }
  return out;
}

export function isFixtureOrigin(url: URL): boolean {
  return fixtureOrigins().has(url.origin);
}
