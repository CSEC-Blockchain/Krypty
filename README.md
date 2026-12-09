<p align="center">
  <img src="public/brand/krypty-icon.svg" width="72" alt="Krypty" />
</p>

<h1 align="center">Krypty</h1>

<p align="center">
  <strong>Find the cracks before attackers do.</strong><br />
  Passive security testing for Web3 DApps.
</p>

<p align="center">
  <a href="https://krypty-three.vercel.app">Live app</a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="#what-krypty-checks">Checks</a> ·
  <a href="#safety-model">Safety model</a> ·
  <a href="#api">API</a>
</p>

<p align="center">
  <img alt="Next.js 16" src="https://img.shields.io/badge/Next.js-16-000000?logo=nextdotjs" />
  <img alt="TypeScript strict" src="https://img.shields.io/badge/TypeScript-strict-3178C6?logo=typescript&logoColor=white" />
  <img alt="Tests" src="https://img.shields.io/badge/tests-241%20passing-4A7A00" />
  <img alt="Scan mode" src="https://img.shields.io/badge/scans-passive%20only-c6ff3d" />
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-blue" /></a>
</p>

---

## Overview

Krypty is an automated security scanner for decentralised applications. Point it at a DApp URL and it:

1. fetches the site through a hardened, SSRF-safe HTTP client;
2. renders it in an isolated Chromium with a passive wallet probe that never signs anything;
3. decodes every request the page sends to the wallet and looks up the contracts it touches, read-only;
4. returns an evidence-backed report in which every finding has a severity, confidence, classification, exact evidence, an explanation and a fix;
5. exports that report as Markdown, or as a ready-to-paste prompt for Claude Code, Cursor or Antigravity.

Krypty is built for teams that ship DApps and want a fast, honest pre-launch check. It reports what it observed, labels what it inferred, and never sends exploit payloads, transactions or signatures.

> **Authorised use only.** Scan only targets you own or are explicitly authorised to test. The UI requires you to confirm this before each scan.

### Principles

| Principle | What it means in practice |
| --- | --- |
| **Passive by design** | No exploit payloads, form submissions, transactions or signatures. Only GET/HEAD requests leave the sandbox. |
| **Evidence or nothing** | Every finding carries the exact evidence it is based on. Nothing is invented. |
| **Honest confidence** | Code patterns are *Heuristic*; only observed behaviour is *Confirmed*. Suspicions are never labelled as confirmed vulnerabilities. |
| **Secrets stay secret** | Credentials are redacted at detection time, before they reach memory, reports, logs or exports. |
| **Fail closed** | If a protection cannot be applied reliably, the request is blocked and the limitation is written into the report. |

---

## Table of contents

- [Quick start](#quick-start)
- [What Krypty checks](#what-krypty-checks)
- [Reading a report](#reading-a-report)
- [Report export and AI agents](#report-export-and-ai-agents)
- [Safety model](#safety-model)
- [Architecture](#architecture)
- [Configuration](#configuration)
- [API](#api)
- [Deployment](#deployment)
- [Development](#development)
- [Known limitations](#known-limitations)
- [Security disclosure](#security-disclosure)
- [Brand and ownership](#brand-and-ownership)
- [License](#license)

---

## Quick start

**Requirements:** Node.js 20.9 or newer, and npm. Chromium is used through `playwright-core`; if no browser is available, scans fall back to static analysis and the report says so.

```bash
npm install
npm run dev
```

Open <http://localhost:3000/dashboard>, enter a DApp URL, confirm you are authorised, and start the scan.

### Try it on the bundled test DApps

The repository ships deliberately vulnerable and clean DApps, plus a mock blockchain, all with **synthetic** credentials and contracts. They run on `127.0.0.1`, which Krypty blocks by default, so their exact origins must be allow-listed:

```bash
# terminal 1: vulnerable DApp :8101, clean DApp :8102, mock chain :8103
npm run fixtures
```

```bash
# terminal 2
KRYPTY_FIXTURE_ORIGINS=http://127.0.0.1:8101,https://127.0.0.1:8102,http://127.0.0.1:8103 \
KRYPTY_RPC_1=http://127.0.0.1:8103/rpc \
KRYPTY_SOURCIFY_URL=http://127.0.0.1:8103 \
npm run dev
```

The dashboard (`/dashboard`) then offers the two test targets. For a terminal-only run, use `npm run demo` with the same variables.

---

## What Krypty checks

| # | Check | What it looks at | How it stays honest |
| --- | --- | --- | --- |
| 1 | **Exposed secrets** | Private keys (PEM, Ethereum), mnemonics, AWS, Stripe live, GitHub, Slack and LLM keys, RPC keys, JWT literals | Redacted at detection time (prefix, length, SHA-256 fingerprint). Public identifiers, placeholders and low-entropy values are ignored. |
| 2 | **Security headers** | CSP (header and meta), frame-ancestors / X-Frame-Options, HSTS, nosniff, Referrer-Policy | Reported as missing hardening, never as an exploit. Maximum severity is Medium. |
| 3 | **HTTPS and mixed content** | Plain-HTTP delivery, HTTPS→HTTP redirect hops, an `http://` variant that does not upgrade, insecure scripts, media and forms | Exact URLs are listed as evidence. |
| 4 | **Unsafe redirects** | Observed redirect chain, redirect parameters carrying external URLs, DOM `location` sinks fed by the URL | No redirect payloads are sent. Only an observed redirect is *Confirmed*. |
| 5 | **Wallet requests** | Every wallet request the page makes, decoded (see below), plus code patterns such as `eth_sign`, EIP-712 without `chainId`, unlimited approvals, no EIP-6963, no `chainChanged` handling | Observed requests are *Confirmed*. Code patterns are always *Heuristic*. |
| 6 | **Authentication** | SIWE fields (nonce, issued-at, expiry), `Math.random` nonces, tokens in Web Storage, session-cookie flags | Frontend signals only. Krypty never claims a backend vulnerability. |
| 7 | **Contract checks** | Up to 8 addresses taken from wallet requests, the page's JSON-RPC calls and its bundles | Read-only lookups. Sourcify-only verification results are *Observations*, and the chain used is always stated. |

### Wallet-request decoding

Krypty injects a passive EIP-1193 provider (also announced via EIP-6963). It answers `eth_requestAccounts` with a **synthetic account**, `0x4b727970747970726f6265000000000000000000` ("Kryptyprobe" in hex), which is not a real wallet. It rejects every signature and transaction with error `4001`.

To reach the wallet flow, Krypty clicks at most **one** "Connect wallet" control and **one** injected-wallet option. It never clicks a control that would submit a form. Every request is then decoded into plain language:

- **Transactions:** `approve`, `increaseAllowance`, `setApprovalForAll`, transfers, Permit2 `approve`, native value sends, contract creation.
- **Typed data:** EIP-2612 permits, Permit2 permits, Seaport orders, plus domain checks for `chainId` and `verifyingContract`.
- **Messages:** SIWE (EIP-4361) domain, nonce, expiry and chain; opaque 32-byte hashes (blind signing); `eth_sign`.

Requests with risky properties become **Confirmed** findings, because they were observed: unlimited approvals, approve-all, broad off-chain permits, blind signing, SIWE domain mismatch, missing nonce or expiry, chain mismatch, and missing `chainId`.

### Contract checks

For each address, Krypty reads the following without sending any transaction:

| Fact | Source |
| --- | --- |
| Is there code at the address? | `eth_getCode` |
| Is the source verified? | Sourcify, plus Etherscan when `ETHERSCAN_API_KEY` is set |
| Is it an upgradeable proxy, and who can upgrade it? | EIP-1967 implementation, admin and beacon slots |
| Who owns it? | `owner()` |
| Is the controller a single key or a multisig? | Code check, then Safe `getThreshold()` / `getOwners()` |

| Finding | Severity | Classification |
| --- | --- | --- |
| A wallet request approves an address that has no contract code | High | Likely |
| Upgradeable contract controlled by a single key | Medium | Likely |
| No verified source (Sourcify and Etherscan both checked) | Medium / Low | Likely |
| No verified source (Sourcify only) | Medium / Low | Observation |
| Contract owned by a single key | Low | Observation |
| Upgradeable contract controlled by a Safe multisig | Informational | Observation |

The chain is inferred, in this order: an explicit wallet chain switch, then the RPC host the page calls, then Ethereum mainnet. The report states which rule applied.

---

## Reading a report

| Field | Values | Meaning |
| --- | --- | --- |
| **Severity** | Critical · High · Medium · Low · Informational | Impact if the issue is real. |
| **Classification** | Confirmed | Directly observed in a response or in runtime behaviour. |
| | Likely | Strong evidence; real-world impact depends on context Krypty cannot see. |
| | Heuristic | A code pattern only. Needs manual review before it is treated as a vulnerability. |
| | Observation | Informational. Not a weakness by itself. |
| **Confidence** | High · Medium · Low | Strength of the evidence behind the classification. |
| **Risk score** | 0–100 | Severity × confidence on a saturating curve. Higher means riskier. |

Each report also includes:

- the decoded wallet requests;
- a contracts table;
- the target's redirect chain and remote address;
- a **Scan limitations** section listing everything Krypty could not observe during that scan.

The report is shown a few seconds after the scan finishes, while it is compiled.

---

## Report export and AI agents

Every report can be exported from the report page:

| Action | Output |
| --- | --- |
| **Download .md** | `krypty-<host>-<id>.md` |
| **Copy markdown** | The same Markdown, copied to the clipboard |
| **Copy for Claude Code / Cursor / Antigravity** | The report wrapped in a short prompt tailored to that agent |

The Markdown format (`krypty-markdown/1`) is designed for both people and agents:

- YAML front matter with the target, scan id, risk score, finding counts and chain;
- findings sorted by severity, each with a metadata table and its evidence in fenced blocks;
- the decoded wallet requests, the contracts table and the limitations;
- an **"Instructions for AI coding agents"** section: fix in severity order, confirm Heuristic findings before changing code, rotate exposed secrets, never run exploits or sign anything, and summarise what was fixed.

Evidence remains redacted in every export.

---

## Safety model

Krypty fetches arbitrary user-supplied URLs, so it is built to never become an SSRF or attack tool.

**Target and destination policy**

- HTTP and HTTPS only, on ports 80, 443, 8080 and 8443. URLs containing credentials are rejected.
- `localhost`, `.local`, `.internal` and single-label hosts are rejected.
- Loopback, private (RFC 1918), link-local and cloud metadata, CGNAT, multicast, reserved, ULA, NAT64, 6to4 and IPv4-mapped addresses are blocked. This includes decimal, hex and octal IP encodings.
- **DNS rebinding:** every address a hostname resolves to is checked, the socket connects to that exact validated address, and the connected remote address is re-checked.
- **Redirects** are followed manually (at most 5), and every hop is re-validated before it is followed.

**Browser sandbox**

- Every request (navigation, subresource, redirect) is intercepted and fulfilled through the same safe client.
- Non-GET/HEAD requests, WebSockets, service workers, downloads and popups are blocked.
- The page's own JSON-RPC POSTs are parsed locally for analysis and never sent.
- Chromium runs behind a dead proxy, so anything that escapes interception (preconnect, DNS prefetch, WebRTC) fails closed.

**Resource limits**

| Limit | Value |
| --- | --- |
| Scan duration | 60 s |
| Per request | 10 s, 3 MB decompressed |
| Assets analysed | 40, at most 12 MB in total |
| Browser requests | 120, 6 concurrent |
| Concurrent scans | 2 per instance |
| Scan rate | 10 per minute per client |
| Contract lookups | 8 addresses, 3 concurrent, 6 s per request, 15 s stage budget |

**Data handling**

- Cookies are never sent, and `Set-Cookie` values are dropped before storage.
- Secrets are redacted at detection time, with a last-resort scrub before findings are stored.
- No database: reports live in the user's browser (`localStorage`) and in short-lived process memory.

---

## Architecture

```text
src/
├─ app/                         Next.js App Router: landing page (/), dashboard (/dashboard), live scan and report
│                               (/dashboard/scan/{id}), finding detail, API routes
├─ components/                  UI: report view, export bar, agent icons, Web3 sections, brand, theme toggle
└─ lib/
   ├─ client/scan-client.ts     NDJSON stream client and browser-side report history
   ├─ report/markdown.ts        Markdown export and agent prompts (pure; runs in the browser)
   └─ scanner/
      ├─ safety/                IP policy, URL validation, DNS-pinned safe fetch, fixture allow-list
      ├─ http/inspect.ts        document fetch, HTTP→HTTPS upgrade check, static script collection
      ├─ browser/inspect.ts     isolated Playwright context, wallet probe, bounded connect flow
      ├─ web3/                  ABI decoding, wallet-request decoder, chain detection, contract lookups
      ├─ checks/                the seven checks
      ├─ findings.ts            schema validation, de-duplication, secret scrubbing
      ├─ scoring.ts             risk score
      └─ orchestrator.ts        stages, progress, limitations
fixtures/server.mjs             vulnerable and clean test DApps and a mock chain (synthetic data only)
scripts/demo-scan.ts            CLI scan runner
tests/                          Vitest unit tests
```

**Scan pipeline**

```text
validate → HTTP inspection → sandboxed browser → asset collection → wallet decoding + contract lookups → checks → score + report
```

**Stack:** Next.js 16 (App Router), React 19, TypeScript (strict), Tailwind CSS v4, Zod, Playwright Core with `@sparticuz/chromium` on serverless, `@noble/hashes`, Vitest.

---

## Configuration

All variables are optional.

| Variable | Purpose | Default |
| --- | --- | --- |
| `ETHERSCAN_API_KEY` | Also check source verification on Etherscan (v2 API). Never logged or included in reports. | unset (Sourcify only) |
| `KRYPTY_RPC_<chainId>` | Override the JSON-RPC endpoint for a chain, e.g. `KRYPTY_RPC_1` | Public endpoints for Ethereum, Base, OP Mainnet, Arbitrum One, Polygon, BNB Smart Chain and Sepolia |
| `KRYPTY_SOURCIFY_URL` | Sourcify server base URL | `https://sourcify.dev/server` |
| `KRYPTY_CHROMIUM_PATH` | Path to a Chromium binary | Playwright's browser, or `@sparticuz/chromium` on serverless |
| `KRYPTY_FIXTURE_ORIGINS` | Comma-separated exact origins allowed despite the IP policy (local test DApps only) | unset |
| `KRYPTY_ALLOW_FIXTURES_IN_PRODUCTION` | Set to `1` to honour fixture origins under `NODE_ENV=production` (local `next start` demos only) | unset |

Every configured endpoint is still subject to the full destination policy.

---

## API

### `POST /api/scans`

Starts a scan and streams its progress as **NDJSON**. Each line is `{"type":"snapshot","scan":{…}}`, and the last line is the finished scan.

```bash
curl -N -X POST https://krypty-three.vercel.app/api/scans \
  -H 'content-type: application/json' \
  -d '{"url":"https://your-dapp.example","authorized":true}'
```

| Status | Meaning |
| --- | --- |
| `200` | Stream started |
| `400` | Invalid body, missing authorisation, or target blocked by the safety policy |
| `413` | Body larger than 4 KB |
| `429` | Rate limit (10 per minute) or scanner busy |

### `GET /api/scans` and `GET /api/scans/{id}`

These return scans held in this server instance's memory. On serverless platforms, rely on the streamed result instead.

### `GET /api/config`

Returns the enabled test-fixture origins, if any.

---

## Deployment

Krypty is deployed on **Vercel**; pushes to `main` deploy to production.

- The scan runs **inside** the `POST /api/scans` request (max duration 90 s), so it works where background work and in-memory state do not outlive a response.
- Chromium comes from `@sparticuz/chromium`. If it cannot launch, the scan falls back to static analysis and the report says so.
- Fixture origins are never configured in production, so local and private targets are always blocked there.

Any Node.js host that can run Next.js and Chromium also works:

```bash
npm run build
```

```bash
npm start
```

---

## Development

| Command | Description |
| --- | --- |
| `npm run dev` | Development server |
| `npm run build` / `npm start` | Production build and server |
| `npm run lint` | ESLint |
| `npm run typecheck` | TypeScript, no emit |
| `npm test` | Vitest unit tests (offline; network access is faked) |
| `npm run fixtures` | Local test DApps and mock chain |
| `npm run demo` | Scan the fixtures from the terminal |

Before opening a pull request:

```bash
npm run lint && npm run typecheck && npm test && npm run build
```

**Contribution rules**

- New checks must return evidence for every finding.
- New checks must use the classification that matches what was actually observed.
- New checks must never send anything other than GET/HEAD to a target.
- Test data must be synthetic and clearly marked as such.

---

## Known limitations

- Only served HTML and JavaScript are analysed: no source maps, authenticated areas or backend.
- Wallet flows behind more than one connect click plus one wallet option, forms or logins are not reached.
- Contract results apply to the inferred chain only. Public RPC or Sourcify outages make lookups partial, and the report says so.
- Heuristics can miss obfuscated code and can match unused code or bundled libraries. They are labelled accordingly.
- Hostname blocking cannot know about split-horizon DNS; the IP check is the authoritative control.
- History is per browser, and the rate limiter is per instance. There is no database by design.

---

## Security disclosure

If you find a vulnerability in Krypty itself, especially any way to make it reach internal addresses, send non-GET requests, or leak secrets, please report it privately to the maintainers through GitHub's private vulnerability reporting for this repository. Do not open a public issue.

---

## Brand and ownership

Krypty is built, owned and maintained by the **CSEC ASTU Blockchain Team**.

- **Krypty mark** (`src/components/brand.tsx`, `src/app/icon.svg`, `public/brand/`): a cracked K on a 24 × 24 grid. A 7-unit stem in the text colour meets an 8-unit chevron in the accent colour. The chevron stops 2.5 units short of the stem, and that gap is the crack. The wordmark is "krypty" in lowercase Geist Sans semibold.
- **Themes:** the site follows the system setting until you pick a theme with the header toggle. The choice is stored in `localStorage` as `krypty:theme`. The accent is lime `#C6FF3D` in dark mode and `#4A7A00` in light mode.
- **CSEC ASTU Blockchain symbol:** used as supplied by the team's identity system (v1.1).
  - On dark grounds the C is paper `#F7F7F5`; on light grounds it is ink `#0B0B0C`. The block is always Genesis Orange `#F7931A`.
  - It is shown at 24 px or larger, and never recoloured, rotated or retyped.
  - Genesis Orange appears only inside the team's symbol.
- **Third-party marks:** the Claude Code, Cursor and Antigravity icons belong to their owners. They only label the export buttons and imply no endorsement.

---

## License

Krypty is released under the [MIT License](LICENSE). © 2026 CSEC ASTU Blockchain Team.

The MIT License covers Krypty's code. It does not grant rights to the Krypty or CSEC ASTU Blockchain names and marks, or to the third-party icons, which remain with their owners.
