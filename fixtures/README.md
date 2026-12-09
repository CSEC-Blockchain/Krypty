# Krypty demo fixtures

Two local targets for demoing the scanner. Start with `node fixtures/server.mjs` (Node 22, no dependencies).

- **VulnSwap** — `http://127.0.0.1:8101` (`FIXTURE_VULN_PORT`). Intentionally insecure: no security headers, plain HTTP, insecure third-party resources, open redirects, hardcoded secrets, risky wallet and weak SIWE code.
  Extra routes: `/to-metadata` (302 to `169.254.169.254`, proves SSRF-via-redirect blocking) and `/to-clean`.
- **SafeSwap** — `https://127.0.0.1:8102` (`FIXTURE_CLEAN_PORT`). Self-signed cert (generated with `openssl` into `fixtures/.certs/`, git-ignored), strong headers, strict CSP, EIP-6963, SIWE with server nonce.

All credentials, keys and tokens are **synthetic** and not valid anywhere. They are assembled at runtime in `server.mjs` so they never appear contiguously in the repo.

Scan them by starting the scanner with:

```
KRYPTY_FIXTURE_ORIGINS=http://127.0.0.1:8101,https://127.0.0.1:8102
```
