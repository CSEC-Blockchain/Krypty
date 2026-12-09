import type { RawFinding, ScanContext } from "../types";
import { findAll, registrableHost, snippet, type CheckFn } from "./util";

export const REDIRECT_PARAMS = /^(next|redirect|redirect_?ur[il]|redirect_?to|return|return_?to|returnurl|return_?path|continue|url|dest|destination|goto|go|target|callback|cb|forward|to|out|r|u)$/i;

function isExternal(dest: URL, page: URL): boolean {
  return registrableHost(dest.hostname) !== registrableHost(page.hostname);
}

export const checkRedirects: CheckFn = (ctx: ScanContext) => {
  const f: RawFinding[] = [];
  const page = ctx.finalUrl;

  // 1. Observed server-side redirect chain.
  const target = ctx.target;
  for (const hop of ctx.http.redirects) {
    let dest: URL;
    try {
      dest = new URL(hop.location);
    } catch {
      continue;
    }
    if (!isExternal(dest, target)) continue;
    // Was the external destination supplied by a parameter in the URL the user asked us to scan?
    const reflectedParam = [...target.searchParams.entries()].find(([, v]) => {
      try {
        return new URL(v).hostname === dest.hostname;
      } catch {
        return false;
      }
    });
    if (reflectedParam) {
      f.push({
        ruleId: "redirects.open-redirect-observed",
        title: "Open redirect: external destination taken from URL parameter",
        severity: "Medium",
        confidence: "High",
        classification: "Confirmed",
        affected: hop.url,
        evidence: [
          { label: "Parameter", value: `${reflectedParam[0]}=${reflectedParam[1]}` },
          { label: "Observed redirect", value: `${hop.status} ${hop.url} → ${hop.location}` },
        ],
        explanation:
          "The server redirected to an external host supplied in a query parameter of the scanned URL. Attackers can use the trusted DApp domain to bounce victims to phishing pages or wallet drainers.",
        impact: "Phishing that appears to originate from the legitimate domain; OAuth/SIWE token leakage when used in auth flows.",
        remediation: "Only redirect to relative paths or an explicit allowlist of hosts. Reject absolute URLs and protocol-relative (//host) values.",
        references: ["https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html"],
      });
    } else {
      f.push({
        ruleId: "redirects.cross-site-hop",
        title: "Target redirects to a different site",
        severity: "Informational",
        confidence: "High",
        classification: "Observation",
        affected: hop.url,
        evidence: [{ label: "Observed redirect", value: `${hop.status} ${hop.url} → ${hop.location}` }],
        explanation: "The scanned URL redirects to a different registrable domain. This is often legitimate (CDN, canonical domain) but should be intentional.",
        impact: "None by itself; confirms where users actually land.",
        remediation: "Verify the redirect destination is expected and owned by you.",
      });
    }
  }

  // 2. Links on the page that pass an external absolute URL in a redirect-style parameter.
  const html = ctx.renderedHtml ?? ctx.documentHtml;
  const hrefs = new Map<string, string>();
  for (const m of html.matchAll(/<a\b[^>]*\bhref\s*=\s*["']([^"']+)["']/gi)) {
    try {
      const u = new URL((m[1] ?? "").replace(/&amp;/g, "&"), page);
      if (u.protocol !== "http:" && u.protocol !== "https:") continue;
      for (const [k, v] of u.searchParams) {
        if (!REDIRECT_PARAMS.test(k)) continue;
        if (/^(https?:)?\/\//i.test(v)) {
          const dest = new URL(v.startsWith("//") ? `https:${v}` : v);
          if (isExternal(dest, page) && !isExternal(u, page)) hrefs.set(u.href, `${k}=${v}`);
        }
      }
    } catch {
      /* ignore */
    }
  }
  if (hrefs.size) {
    f.push({
      ruleId: "redirects.param-external-url",
      title: "Same-site links pass external URLs in redirect parameters",
      severity: "Low",
      confidence: "Medium",
      classification: "Heuristic",
      affected: page.href,
      evidence: [...hrefs.entries()].slice(0, 10).map(([href, p]) => ({ label: `Parameter ${p.split("=")[0]}`, value: href })),
      explanation:
        "Internal endpoints accept full external URLs as redirect targets. This is the typical shape of an open redirect. Krypty does not send redirect payloads, so whether the endpoint validates the destination was not tested.",
      impact: "If unvalidated: phishing via the trusted domain.",
      remediation: "Pass relative paths or opaque identifiers instead of full URLs, and validate destinations server-side against an allowlist.",
    });
  }

  // 3. DOM-based redirect sinks fed by URL-controlled sources.
  const SOURCE = /(URLSearchParams\([^)]*location|searchParams\.get\(|location\.(search|hash)|document\.URL|document\.location\.(search|hash))/;
  const sink = /(?:window\.|document\.|self\.|top\.)?location(?:\.href)?\s*=(?!=)\s*([^;\n]{1,160})|location\.(?:assign|replace)\(\s*([^)\n]{1,160})\)/g;
  const seen = new Set<string>();
  for (const m of findAll(ctx.assets, sink)) {
    const expr = (m.match[1] ?? m.match[2] ?? "").trim();
    // Look back ~600 chars for the variable feeding the sink.
    const window = m.asset.body.slice(Math.max(0, m.index - 600), m.index + m.match[0].length);
    const ident = /^[A-Za-z_$][\w$]*$/.test(expr) ? expr : null;
    const direct = SOURCE.test(expr);
    const viaVar = ident ? new RegExp(`\\b${ident.replace(/\$/g, "\\$")}\\s*=\\s*[^;\\n]*${SOURCE.source}`).test(window) : false;
    if (!direct && !viaVar) continue;
    const guarded = /startsWith\(\s*["'`]\/|new URL\([^)]*\)\.(origin|host)|allow(ed)?(list|hosts|origins)|isSafeRedirect|sameOrigin/i.test(window);
    if (guarded) continue;
    const key = `${m.asset.url}:${expr}`;
    if (seen.has(key)) continue;
    seen.add(key);
    f.push({
      ruleId: "redirects.dom-sink",
      title: "Client-side redirect uses a URL-controlled value without validation",
      severity: "Medium",
      confidence: "Medium",
      classification: "Heuristic",
      affected: m.asset.url.split("#")[0]!,
      evidence: [{ label: "Sink", value: snippet(m.asset.body, m.index, m.match[0].length), location: m.location }],
      explanation:
        "JavaScript assigns window.location from a query-string/hash value with no visible validation. A crafted link can redirect users to an attacker site (DOM-based open redirect) or, with `javascript:` URLs, execute script.",
      impact: "Phishing via the trusted domain; potential DOM XSS via javascript: URLs.",
      remediation: "Only allow relative paths (and reject `//`), or compare `new URL(value, location.origin).origin` against an allowlist before navigating.",
      references: ["https://cwe.mitre.org/data/definitions/601.html"],
    });
  }
  return f;
};
