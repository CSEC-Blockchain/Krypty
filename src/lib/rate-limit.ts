const g = globalThis as unknown as { __kryptyRate?: Map<string, number[]> };
const buckets: Map<string, number[]> = (g.__kryptyRate ??= new Map());

/** Sliding-window in-memory rate limiter. Returns false when the limit is exceeded. */
export function rateLimit(key: string, max: number, windowMs: number): boolean {
  const now = Date.now();
  const hits = (buckets.get(key) ?? []).filter((t) => now - t < windowMs);
  if (hits.length >= max) {
    buckets.set(key, hits);
    return false;
  }
  hits.push(now);
  buckets.set(key, hits);
  return true;
}
