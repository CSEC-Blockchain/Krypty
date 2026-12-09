import type { RawFinding, ScanContext } from "../types";
import type { CheckFn } from "./util";

export function parseCsp(policy: string): Map<string, string[]> {
  const out = new Map<string, string[]>();
  for (const part of policy.split(";")) {
    const [name, ...values] = part.trim().split(/\s+/);
    if (name && !out.has(name.toLowerCase())) out.set(name.toLowerCase(), values.map((v) => v.toLowerCase()));
  }
  return out;
}

function metaCsp(html: string): string | null {
  const m = /<meta[^>]+http-equiv\s*=\s*["']?content-security-policy["']?[^>]*content\s*=\s*["']([^"']+)["']/i.exec(html);
  return m?.[1] ?? null;
}

const NOT_EXPLOIT =
  "A missing header is a hardening gap, not a vulnerability by itself: it removes a layer of defence that would limit the impact of other bugs.";

export const checkHeaders: CheckFn = (ctx: ScanContext) => {
  const f: RawFinding[] = [];
  const h = ctx.http.headers;
  const affected = ctx.finalUrl.href;
  const isHttps = ctx.finalUrl.protocol === "https:";
  const show = (name: string) => ({ label: `Response header: ${name}`, value: h[name] ?? "(absent)", location: affected });

  // --- Content-Security-Policy
  const cspHeader = h["content-security-policy"];
  const cspMeta = metaCsp(ctx.documentHtml);
  const csp = cspHeader ?? cspMeta;
  if (!csp) {
    f.push({
      ruleId: "headers.csp-missing",
      title: "Content-Security-Policy is not set",
      severity: "Medium",
      confidence: "High",
      classification: "Confirmed",
      affected,
      evidence: [
        show("content-security-policy"),
        ...(h["content-security-policy-report-only"] ? [{ label: "Report-only policy (not enforced)", value: h["content-security-policy-report-only"]! }] : []),
      ],
      explanation: `The page does not enforce a Content Security Policy. For a DApp, any XSS or compromised third-party script runs with full access to the wallet connection and can trigger malicious signing or approval prompts. ${NOT_EXPLOIT}`,
      impact: "Script injection (XSS, compromised CDN, malicious dependency) is not contained by the browser.",
      remediation:
        "Serve a strict CSP, e.g. `default-src 'self'; script-src 'self' 'nonce-{random}'; connect-src 'self' https://<rpc-hosts>; frame-ancestors 'none'; object-src 'none'; base-uri 'self'`. Start in Report-Only mode, then enforce.",
      references: ["https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP", "https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html"],
    });
  } else {
    const d = parseCsp(csp);
    const script = d.get("script-src") ?? d.get("default-src") ?? [];
    const hasNonceOrHash = script.some((v) => v.startsWith("'nonce-") || v.startsWith("'sha"));
    const weak: string[] = [];
    if (script.includes("'unsafe-inline'") && !hasNonceOrHash && !script.includes("'strict-dynamic'")) weak.push("'unsafe-inline' allows injected inline scripts");
    if (script.includes("'unsafe-eval'")) weak.push("'unsafe-eval' allows string-to-code execution");
    if (script.some((v) => v === "*" || v === "http:" || v === "https:" || v === "data:")) weak.push("wildcard/scheme source lets scripts load from any host");
    if (!d.has("script-src") && !d.has("default-src")) weak.push("no script-src or default-src directive — scripts are unrestricted");
    if (weak.length) {
      f.push({
        ruleId: "headers.csp-weak",
        title: "Content-Security-Policy allows unsafe script sources",
        severity: "Low",
        confidence: "High",
        classification: "Confirmed",
        affected,
        evidence: [{ label: cspHeader ? "content-security-policy" : "<meta> CSP", value: csp }, { label: "Weaknesses", value: weak.join("; ") }],
        explanation: `The CSP is present but its script policy does not meaningfully restrict injected code. ${NOT_EXPLOIT}`,
        impact: "XSS payloads may still execute despite the policy.",
        remediation: "Remove 'unsafe-inline'/'unsafe-eval' and wildcard sources from script-src; use nonces or hashes with 'strict-dynamic'.",
        references: ["https://csp-evaluator.withgoogle.com/"],
      });
    }
  }

  // --- Frame protections
  const xfo = (h["x-frame-options"] ?? "").toUpperCase();
  const frameAncestors = cspHeader ? parseCsp(cspHeader).get("frame-ancestors") : undefined; // not honoured in <meta>
  if (!(xfo.includes("DENY") || xfo.includes("SAMEORIGIN")) && !frameAncestors) {
    f.push({
      ruleId: "headers.framing",
      title: "No clickjacking protection (X-Frame-Options / frame-ancestors)",
      severity: "Medium",
      confidence: "High",
      classification: "Confirmed",
      affected,
      evidence: [show("x-frame-options"), { label: "CSP frame-ancestors", value: "(absent)" }],
      explanation: `The page can be embedded in a frame on any origin. Attackers can overlay a framed DApp to trick users into clicking "Connect", "Approve" or "Swap". ${NOT_EXPLOIT}`,
      impact: "Clickjacking of wallet-connected actions.",
      remediation: "Send `Content-Security-Policy: frame-ancestors 'none'` (or a specific allowlist) and `X-Frame-Options: DENY` for older browsers.",
      references: ["https://owasp.org/www-community/attacks/Clickjacking"],
    });
  }

  // --- HSTS (meaningful only over HTTPS; HTTP targets are reported by the transport check)
  if (isHttps) {
    const hsts = h["strict-transport-security"];
    const maxAge = Number(/max-age\s*=\s*"?(\d+)/i.exec(hsts ?? "")?.[1] ?? NaN);
    if (!hsts) {
      f.push({
        ruleId: "headers.hsts-missing",
        title: "Strict-Transport-Security (HSTS) is not set",
        severity: "Low",
        confidence: "High",
        classification: "Confirmed",
        affected,
        evidence: [show("strict-transport-security")],
        explanation: `Without HSTS, a user typing the domain or following an http:// link can be intercepted before the HTTPS redirect (SSL stripping). ${NOT_EXPLOIT}`,
        impact: "First-visit downgrade / man-in-the-middle on hostile networks.",
        remediation: "Send `Strict-Transport-Security: max-age=63072000; includeSubDomains; preload` and consider HSTS preload.",
        references: ["https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security"],
      });
    } else if (!Number.isFinite(maxAge) || maxAge < 15552000) {
      f.push({
        ruleId: "headers.hsts-short",
        title: "HSTS max-age is shorter than 180 days",
        severity: "Low",
        confidence: "High",
        classification: "Confirmed",
        affected,
        evidence: [show("strict-transport-security")],
        explanation: "A short HSTS lifetime reduces the window in which browsers refuse plaintext connections.",
        impact: "Reduced downgrade protection.",
        remediation: "Use max-age of at least 15552000 (180 days); 63072000 (2 years) is recommended.",
      });
    }
  }

  // --- X-Content-Type-Options
  if ((h["x-content-type-options"] ?? "").toLowerCase() !== "nosniff") {
    f.push({
      ruleId: "headers.nosniff",
      title: "X-Content-Type-Options: nosniff is not set",
      severity: "Low",
      confidence: "High",
      classification: "Confirmed",
      affected,
      evidence: [show("x-content-type-options")],
      explanation: `Browsers may MIME-sniff responses, which can turn user-controlled uploads or JSON responses into executable script. ${NOT_EXPLOIT}`,
      impact: "Content-type confusion.",
      remediation: "Send `X-Content-Type-Options: nosniff` on all responses.",
    });
  }

  // --- Referrer-Policy
  const rp = (h["referrer-policy"] ?? "").toLowerCase();
  if (!rp || rp.includes("unsafe-url") || rp === "no-referrer-when-downgrade") {
    f.push({
      ruleId: "headers.referrer-policy",
      title: rp ? "Referrer-Policy leaks full URLs" : "Referrer-Policy is not set",
      severity: "Low",
      confidence: "High",
      classification: "Confirmed",
      affected,
      evidence: [show("referrer-policy")],
      explanation: `Full URLs (which may contain wallet addresses, referral codes or tokens in query strings) can be leaked to third-party hosts via the Referer header. Modern browsers default to strict-origin-when-cross-origin, which limits impact. ${NOT_EXPLOIT}`,
      impact: "Leakage of URL parameters to third parties.",
      remediation: "Send `Referrer-Policy: strict-origin-when-cross-origin` (or `no-referrer`).",
    });
  }

  return f;
};
