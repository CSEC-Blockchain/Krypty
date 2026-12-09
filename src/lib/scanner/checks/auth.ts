import type { RawFinding, ScanContext } from "../types";
import { findAll, snippet, type CheckFn } from "./util";

const FRONTEND_ONLY = "This observation is based on publicly served frontend code only; the backend may enforce additional protections that Krypty cannot observe.";

export const checkAuth: CheckFn = (ctx: ScanContext) => {
  const f: RawFinding[] = [];
  const assets = ctx.assets;

  // --- SIWE (EIP-4361) message structure.
  for (const m of findAll(assets, /wants you to sign in with your Ethereum account/).slice(0, 3)) {
    const win = m.asset.body.slice(Math.max(0, m.index - 200), m.index + 1200);
    const missing = [
      !/Nonce:/i.test(win) && "Nonce",
      !/Issued At:/i.test(win) && "Issued At",
      !/Expiration Time:/i.test(win) && "Expiration Time",
    ].filter(Boolean) as string[];
    if (missing.includes("Nonce")) {
      f.push({
        ruleId: "auth.siwe-no-nonce",
        title: "Sign-In with Ethereum message has no nonce",
        severity: "High",
        confidence: "Medium",
        classification: "Likely",
        affected: m.asset.url.split("#")[0]!,
        evidence: [
          { label: "SIWE message template", value: snippet(m.asset.body, m.index, 60, 160), location: m.location },
          { label: "Missing fields", value: missing.join(", ") },
        ],
        explanation: `The sign-in message is built without a server-issued nonce. A captured signature can then be replayed to log in as the victim indefinitely. ${FRONTEND_ONLY}`,
        impact: "Authentication replay / account takeover.",
        remediation: "Fetch a single-use, server-generated nonce for every login, include it (plus Issued At and Expiration Time) in the EIP-4361 message, and verify and invalidate it server-side.",
        references: ["https://eips.ethereum.org/EIPS/eip-4361", "https://docs.login.xyz/"],
      });
    } else if (missing.length) {
      f.push({
        ruleId: "auth.siwe-no-expiry",
        title: "Sign-In with Ethereum message lacks timestamps",
        severity: "Low",
        confidence: "Medium",
        classification: "Likely",
        affected: m.asset.url.split("#")[0]!,
        evidence: [{ label: "Missing fields", value: missing.join(", "), location: m.location }],
        explanation: `Without Issued At / Expiration Time, signed messages remain valid indefinitely if the nonce is not strictly single-use. ${FRONTEND_ONLY}`,
        impact: "Longer replay window.",
        remediation: "Include Issued At and a short Expiration Time in SIWE messages and enforce them on the server.",
      });
    }
  }

  // --- Client-side nonce generation.
  const weakNonce = findAll(assets, /nonce[\w$]*\s*(?:[:=(]|\(\)\s*\{|=>)[^;]{0,160}Math\.random/i);
  if (weakNonce.length) {
    f.push({
      ruleId: "auth.client-nonce",
      title: "Nonce generated in the browser with Math.random",
      severity: "Medium",
      confidence: "Medium",
      classification: "Heuristic",
      affected: weakNonce[0]!.asset.url.split("#")[0]!,
      evidence: weakNonce.slice(0, 3).map((m) => ({ label: "Code", value: snippet(m.asset.body, m.index, m.match[0].length), location: m.location })),
      explanation: `Authentication nonces must be unpredictable and issued/tracked by the server. Math.random is not cryptographically secure, and a client-chosen nonce provides no replay protection. ${FRONTEND_ONLY}`,
      impact: "Predictable or replayable authentication challenges.",
      remediation: "Generate nonces server-side with a CSPRNG (e.g. siwe's generateNonce on the server), store them, and accept each one only once.",
    });
  }

  // --- Bearer tokens in Web Storage.
  const storage = findAll(assets, /(localStorage|sessionStorage)\.setItem\(\s*["'`]([^"'`]*(?:token|jwt|auth|session|access|bearer|credential)[^"'`]*)["'`]/i);
  if (storage.length) {
    f.push({
      ruleId: "auth.token-in-web-storage",
      title: "Authentication token stored in Web Storage",
      severity: "Medium",
      confidence: "High",
      classification: "Likely",
      affected: storage[0]!.asset.url.split("#")[0]!,
      evidence: storage.slice(0, 5).map((m) => ({ label: `${m.match[1]} key "${m.match[2]}"`, value: snippet(m.asset.body, m.index, m.match[0].length, 40), location: m.location })),
      explanation: `Session/JWT tokens written to localStorage or sessionStorage are readable by any script on the origin, so a single XSS or malicious dependency can exfiltrate them. ${FRONTEND_ONLY}`,
      impact: "Session theft via XSS.",
      remediation: "Keep session tokens in Secure, HttpOnly, SameSite cookies, and pair with a strict CSP.",
      references: ["https://cheatsheetseries.owasp.org/cheatsheets/HTML5_Security_Cheat_Sheet.html#local-storage"],
    });
  }

  // --- Session cookies set on the document response (values are never stored).
  const isHttps = ctx.finalUrl.protocol === "https:";
  for (const c of ctx.http.setCookies) {
    const name = c.split("=")[0] ?? "";
    if (!/sess|token|auth|jwt|sid|login/i.test(name)) continue;
    const lower = c.toLowerCase();
    const issues = [
      !lower.includes("httponly") && "missing HttpOnly",
      isHttps && !lower.includes("secure") && "missing Secure",
      !lower.includes("samesite") && "missing SameSite",
    ].filter(Boolean) as string[];
    if (!issues.length) continue;
    f.push({
      ruleId: "auth.cookie-flags",
      title: `Session-like cookie "${name}" ${issues.join(", ")}`,
      severity: issues.includes("missing HttpOnly") || issues.includes("missing Secure") ? "Medium" : "Low",
      confidence: "High",
      classification: "Confirmed",
      affected: ctx.finalUrl.href,
      evidence: [{ label: "Set-Cookie (value redacted)", value: c }],
      explanation: "A cookie whose name suggests a session or auth token is set without recommended protection flags.",
      impact: "Token theft via XSS (HttpOnly), network interception (Secure) or CSRF (SameSite).",
      remediation: "Set session cookies with `Secure; HttpOnly; SameSite=Lax` (or Strict) and a narrow Path.",
    });
  }
  return f;
};
