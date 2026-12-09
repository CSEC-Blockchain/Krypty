/** Hard limits for every scan. Exceeding any of these truncates or aborts — never extends. */
export const LIMITS = {
  /** Wall-clock budget for a whole scan. */
  scanDurationMs: 60_000,
  /** Per-request timeout (connect + full body). */
  requestTimeoutMs: 10_000,
  /** Max bytes read from a single response (after decompression). */
  maxResponseBytes: 3 * 1024 * 1024,
  /** Max total bytes of assets kept for analysis. */
  maxTotalAssetBytes: 12 * 1024 * 1024,
  /** Max script/HTML assets analysed. */
  maxAssets: 40,
  /** Max network requests the browser may make (each one validated). */
  maxBrowserRequests: 120,
  /** Max concurrent outbound requests per scan. */
  maxConcurrentRequests: 6,
  /** Max redirect hops followed by the HTTP inspector. */
  maxRedirects: 5,
  /** Browser navigation budget. */
  navigationTimeoutMs: 20_000,
  /** Extra settle time after load for lazy scripts / wallet probing. */
  settleMs: 2_500,
  /** Concurrent scans across the whole server. */
  maxConcurrentScans: 2,
  /** In-memory scan history size. */
  maxStoredScans: 50,
  /** Ports a target may use. Fixture origins (dev only) are additionally allowed. */
  allowedPorts: new Set([80, 443, 8080, 8443]),
} as const;
