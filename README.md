<img src="public/brand/krypty-icon.svg" width="56" alt="Krypty mark" />

# Krypty

**Find the cracks before attackers do.** A product of the **CSEC ASTU Blockchain Team**.

Krypty is an automated, *passive* security testing platform for Web3 DApps. Enter a DApp URL; Krypty renders it in an isolated
Chromium, inspects its HTTP surface and served code, and produces an evidence-backed report: every finding has a severity,
confidence, classification, exact evidence, an explanation and a fix.

> Only scan targets you own or are explicitly authorized to test.

## Quick start

```bash
npm install
npm run fixtures            # terminal 1: vulnerable (http://127.0.0.1:8101) + clean (https://127.0.0.1:8102) DApps, mock chain (http://127.0.0.1:8103)
KRYPTY_FIXTURE_ORIGINS=http://127.0.0.1:8101,https://127.0.0.1:8102,http://127.0.0.1:8103 \
KRYPTY_RPC_1=http://127.0.0.1:8103/rpc KRYPTY_SOURCIFY_URL=http://127.0.0.1:8103 npm run dev   # terminal 2
```

The mock chain serves a synthetic token proxy, its implementation and a router so contract checks run offline. Leave out
`KRYPTY_RPC_1` and `KRYPTY_SOURCIFY_URL` to use the public defaults instead.

Open http://localhost:3000, tick the authorization box, and pick **vulnerable** or **clean**.

CLI demo (no UI): `KRYPTY_FIXTURE_ORIGINS=http://127.0.0.1:8101,https://127.0.0.1:8102 npm run demo`

Chromium: Krypty uses `playwright-core` (pinned to match the installed browser). Point it at a specific binary with
`KRYPTY_CHROMIUM_PATH`. If the browser cannot launch, the scan continues with static HTTP analysis and says so in the report.

## Checks

| # | Check | What it looks at | Honesty rule |
|---|---|---|---|
| 1 | Exposed secrets | PEM/Ethereum private keys, mnemonics, AWS, Stripe live, GitHub, Slack, LLM keys, RPC keys, JWT literals | Values are **redacted at detection time** (prefix + length + sha256 fingerprint). Public identifiers (WalletConnect projectId, contract addresses, placeholders, low-entropy hex) are ignored. |
| 2 | Security headers | CSP (header + meta), frame-ancestors/XFO, HSTS, nosniff, Referrer-Policy | Reported as *missing hardening*, never as an exploit; max severity Medium. |
| 3 | HTTPS & mixed content | Plain-HTTP delivery, HTTPS→HTTP redirect hops, http:// variant not upgrading, insecure scripts/media/forms | Lists exact URLs as evidence. |
| 4 | Unsafe redirects | Observed redirect chain, redirect params carrying external URLs, DOM `location =` sinks fed by the URL | **No redirect payloads are sent.** Only a redirect actually observed for the scanned URL is "Confirmed". |
| 5 | Wallet integration | Runtime: a passive EIP-1193 probe records provider calls (and whether a user gesture was active) and **rejects every signing/tx request**. Static: eth_sign, dynamic personal_sign, EIP-712 without chainId, unlimited approvals, no EIP-6963, no chainChanged/accountsChanged | Code patterns are always classified **Heuristic**. |
| 6 | Authentication | SIWE message fields (Nonce, Issued At, Expiration), Math.random nonces, tokens in Web Storage, session-cookie flags | Frontend signals only; never claims backend vulnerabilities. |
| 7 | Contract checks | Addresses from wallet requests, the page's JSON-RPC calls and bundles (max 8). Read-only: `eth_getCode`, EIP-1967 implementation/admin/beacon slots, `owner()`, Safe `getThreshold`/`getOwners`, Sourcify (and Etherscan if `ETHERSCAN_API_KEY` is set). Flags approvals to addresses with no code, unverified source, upgrade keys held by one EOA, EOA owners; notes Safe-controlled upgrades | Verification checked on Sourcify only is an **Observation**. The chain is inferred (wallet switch → RPC host → mainnet) and the report says which. Krypty does not analyse what an owner can do. |

### Wallet-request decoding

The probe answers `eth_requestAccounts` with a **synthetic account** (`0x4b727970747970726f6265000000000000000000`, "Kryptyprobe",
not a real wallet) and rejects every signature and transaction with error 4001. To reach the wallet flow Krypty clicks at most
**one** "Connect wallet" control and **one** injected-wallet option. Every request the page made is decoded into plain language:
`approve` / `increaseAllowance` / `setApprovalForAll` / transfers / Permit2, EIP-2612 and Permit2 permits, Seaport orders,
SIWE messages (domain, nonce, expiry, chain) and blind hashes. Requests with risky properties become **Confirmed** findings,
because they were observed, not inferred. The page's own JSON-RPC POSTs are parsed from the blocked request and never sent.

### Report export

Every report can be downloaded or copied as Markdown (YAML front matter, findings with evidence, decoded wallet requests,
contracts, limitations, and instructions for coding agents). The **Copy for Claude Code / Cursor / Antigravity** buttons wrap
the same report in a short agent-specific prompt. Evidence stays redacted in the export.

Classifications: **Confirmed** (directly observed), **Likely** (strong evidence, context-dependent), **Heuristic** (code pattern,
needs review), **Observation** (informational). Risk score is 0–100 (higher = riskier), weighted by severity × confidence on a
saturating curve.

## Architecture

```
src/lib/scanner/
  safety/ip-policy.ts         blocked CIDRs (loopback, RFC1918, link-local/metadata, CGNAT, multicast, reserved, ULA, NAT64, 6to4, IPv4-mapped…)
  safety/url-validate.ts      scheme/host/port/credential policy (used for target, every redirect hop, every browser subrequest)
  safety/safe-fetch.ts        the only network client: DNS-pinned connect, per-hop redirect re-validation, size/time caps, no cookies sent or stored
  safety/fixture-allowlist.ts exact-origin dev escape hatch for local fixtures
  http/inspect.ts             document fetch, http→https upgrade check, static script collection
  browser/inspect.ts          isolated Playwright context; ALL requests intercepted and fulfilled via safe-fetch
  checks/*.ts                 the seven checks
  web3/                       ABI + calldata decoding, wallet-request decoder, chain detection, read-only contract lookups
  findings.ts                 Zod validation, de-duplication, last-resort secret scrubbing
  scoring.ts · redact.ts · limits.ts · orchestrator.ts (stages, progress, in-memory history)
src/app/                      dashboard, live scan/report, finding detail, API routes
src/lib/report/markdown.ts    Markdown export and agent prompts (pure; runs in the browser)
fixtures/server.mjs           intentionally vulnerable + clean local DApps and a mock chain (synthetic credentials and contracts only)
```

## Safety model (Krypty must not become an SSRF tool)

- HTTP/HTTPS only; ports 80/443/8080/8443; no `user:pass@` URLs; `localhost`, `.local`, `.internal`, single-label hosts rejected.
- IP literals (including decimal/hex/octal encodings normalised by the URL parser and IPv4-mapped IPv6) are checked against the block list.
- **DNS rebinding:** the custom `lookup` resolves *all* addresses, rejects the request if *any* is prohibited, and the socket connects to that exact validated address. The connected `remoteAddress` is re-checked.
- **Redirects** are followed manually (max 5) and every hop is re-validated before it is followed.
- **Browser:** every request (navigation, subresource, redirect) is intercepted and fulfilled by `safeFetch`; non-GET/HEAD requests, WebSockets, service workers, downloads and popups are blocked. Chromium is launched with a dead proxy so anything that escapes interception (preconnect, DNS prefetch, WebRTC) fails closed.
- Limits: 60 s per scan, 10 s per request, 3 MB per response (decompressed), 40 assets / 12 MB total, 120 browser requests, 6 concurrent requests, 2 concurrent scans, 10 scans/min per client.
- No transactions, signatures, form submissions or exploit payloads. Cookies are never sent; Set-Cookie values are dropped before storage.
- Contract lookups go through the same safe client (one POST per JSON-RPC read, no redirects, 512 KB / 6 s caps, 15 s stage budget, 3 at a time). Endpoints: free public RPC (`KRYPTY_RPC_<chainId>` overrides), Sourcify (`KRYPTY_SOURCIFY_URL`), and Etherscan only with `ETHERSCAN_API_KEY`. The key is never logged or put in reports.

### Deployment (Vercel / serverless)

- `POST /api/scans` runs the scan **inside the request** and streams progress as NDJSON, so it works where background work and
  in-memory state do not survive a response. Completed reports are kept in the browser's `localStorage`.
- On Vercel, Chromium comes from `@sparticuz/chromium` (bundled into the scan function). If it cannot launch, the scan falls back to
  static HTTP analysis and the report says so.
- Fixture origins are not configured in production, so localhost/private targets are always blocked there.

### Known limitations

- Fixture targets live on 127.0.0.1, so they are only scannable when `KRYPTY_FIXTURE_ORIGINS` lists their exact origins (ignored when `NODE_ENV=production` unless `KRYPTY_ALLOW_FIXTURES_IN_PRODUCTION=1`). Self-signed TLS is accepted **only** for those origins.
- Hostname-based blocking cannot know about split-horizon/internal DNS names that resolve to public IPs; the IP check is the authoritative control.
- History is per-browser (localStorage) plus per-process memory; no database by design. The rate limiter is per-instance.
- Heuristics can miss obfuscated code and can match unused code paths or bundled libraries — they are labelled accordingly.
- Static analysis covers served HTML/JS only (no source maps, no authenticated areas, no backend).
- Wallet flows behind more than one connect click plus one wallet option, forms, or logins are not reached. Contract results apply to the inferred chain only, and public RPC or Sourcify outages make lookups partial (the report says so).

## Verification

```bash
npm run lint && npm run typecheck && npm test && npm run build
```

## Brand and ownership

Krypty is built, owned and maintained by the **CSEC ASTU Blockchain Team** at Adama Science and Technology University
(Adama, Ethiopia). The product carries the team's identity in the site header, the footer and the dashboard's Ownership section.

- **Krypty mark** (`src/components/brand.tsx`, `src/app/icon.svg`, `public/brand/`): a cracked K on a 24 × 24 grid. It has a
  7-unit stem in the text colour and an 8-unit chevron in the accent colour, and the chevron's tip stops 2.5 units short of the
  stem. That gap at the joint is the crack. Wordmark: "krypty" in lowercase Geist Sans semibold.
- **Light and dark mode**: the site follows the system setting until you pick a theme with the header toggle; the choice is
  stored in `localStorage` (`krypty:theme`). In light mode the accent darkens to `#4A7A00` so it stays readable on paper.
- **CSEC ASTU Blockchain symbol**: used as supplied by the team's identity system (v1.1): the dark-ground artwork with a
  paper `#F7F7F5` C on dark grounds or an ink `#0B0B0C` C on light grounds, and a Genesis Orange `#F7931A` block, both shown at 24 px or larger and never recoloured, rotated or retyped.
  Krypty's own UI keeps its lime accent; Genesis Orange appears only inside the team's symbol.
