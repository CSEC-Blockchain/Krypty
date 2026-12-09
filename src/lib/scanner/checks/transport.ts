import type { RawFinding, ScanContext } from "../types";
import { htmlResourceUrls, type CheckFn } from "./util";

const ACTIVE_TYPES = new Set(["script", "stylesheet", "xhr", "fetch", "document", "websocket", "eventsource", "other"]);

export const checkTransport: CheckFn = (ctx: ScanContext) => {
  const f: RawFinding[] = [];
  const page = ctx.finalUrl;
  const affected = page.href;

  if (page.protocol === "http:") {
    f.push({
      ruleId: "transport.plain-http",
      title: "DApp is served over unencrypted HTTP",
      severity: "High",
      confidence: "High",
      classification: "Confirmed",
      affected,
      evidence: [
        { label: "Final document URL", value: page.href },
        { label: "Redirect chain", value: ctx.http.redirects.length ? ctx.http.redirects.map((r) => `${r.status} ${r.url} → ${r.location}`).join("\n") : "(no redirects — no upgrade to HTTPS)" },
      ],
      explanation:
        "The application is delivered without TLS. Anyone on the network path (public Wi-Fi, ISP, compromised router) can read and modify the page — including injecting JavaScript that swaps destination addresses or requests malicious signatures.",
      impact: "Full man-in-the-middle control of the DApp frontend.",
      remediation: "Serve the site exclusively over HTTPS, redirect all HTTP requests with 301/308 to HTTPS, and enable HSTS.",
      references: ["https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html"],
    });
  }

  // HTTPS downgrade within the redirect chain.
  const downgrade = ctx.http.redirects.find((r) => r.url.startsWith("https:") && r.location.startsWith("http:"));
  if (downgrade) {
    f.push({
      ruleId: "transport.redirect-downgrade",
      title: "Redirect chain downgrades from HTTPS to HTTP",
      severity: "High",
      confidence: "High",
      classification: "Confirmed",
      affected: downgrade.url,
      evidence: [{ label: "Downgrading hop", value: `${downgrade.status} ${downgrade.url} → ${downgrade.location}` }],
      explanation: "A redirect moves the user from an encrypted to an unencrypted URL, exposing the subsequent page to interception.",
      impact: "Man-in-the-middle after the downgrade hop.",
      remediation: "Ensure every redirect targets an https:// URL.",
    });
  }

  // HTTP → HTTPS upgrade for HTTPS sites.
  const v = ctx.http.httpVariant;
  if (page.protocol === "https:" && v && v.status !== null) {
    const upgrades = v.status >= 300 && v.status < 400 && (v.location ?? "").startsWith("https:");
    if (!upgrades) {
      f.push({
        ruleId: "transport.no-https-redirect",
        title: "HTTP version of the site does not redirect to HTTPS",
        severity: "Medium",
        confidence: "High",
        classification: "Confirmed",
        affected: page.href.replace(/^https:/, "http:"),
        evidence: [{ label: "http:// response", value: `HTTP ${v.status}${v.location ? ` → ${v.location}` : " (served content without upgrading)"}` }],
        explanation: "Requests to the http:// origin are answered without upgrading to HTTPS, so users who follow plain links can be served a tampered page.",
        impact: "Downgrade / man-in-the-middle for users arriving via http://.",
        remediation: "Return a 301/308 redirect to the https:// URL for every HTTP request and enable HSTS.",
      });
    }
  }

  // Insecure subresources: observed by the browser + declared in HTML (Chromium blocks active mixed content before it is requested).
  const insecure = new Map<string, { type: string; source: string }>();
  for (const r of ctx.requests) {
    if (r.url.startsWith("http:") && r.url !== page.href && !(r.resourceType === "document" && r.url.split("#")[0] === page.href.split("#")[0])) {
      insecure.set(r.url, { type: r.resourceType, source: `browser request (${r.outcome}${r.reason ? `: ${r.reason}` : ""})` });
    }
  }
  const html = ctx.renderedHtml ?? ctx.documentHtml;
  for (const res of [...htmlResourceUrls(ctx.documentHtml, page), ...htmlResourceUrls(html, page)]) {
    if (!res.url.startsWith("http:") || res.tag === "form") continue;
    if (res.tag === "link" && !(res.rel ?? "").match(/stylesheet|preload|modulepreload|icon|manifest/)) continue;
    const type = res.tag === "link" ? (res.rel?.includes("stylesheet") ? "stylesheet" : "other") : res.tag === "img" ? "image" : res.tag === "iframe" ? "document" : res.tag === "script" ? "script" : "media";
    if (!insecure.has(res.url)) insecure.set(res.url, { type, source: `<${res.tag} ${res.attr}> in HTML` });
  }
  // Same-origin requests on an HTTP page are already covered by transport.plain-http.
  const thirdOrigin = [...insecure.entries()].filter(([u]) => page.protocol === "https:" || new URL(u).origin !== page.origin);
  const active = thirdOrigin.filter(([, i]) => ACTIVE_TYPES.has(i.type));
  const passive = thirdOrigin.filter(([, i]) => !ACTIVE_TYPES.has(i.type));
  const mixed = page.protocol === "https:";
  if (active.length) {
    f.push({
      ruleId: "transport.insecure-active",
      title: mixed ? "Mixed content: scripts or active resources loaded over HTTP" : "Third-party scripts or active resources loaded over HTTP",
      severity: "High",
      confidence: "High",
      classification: "Confirmed",
      affected,
      evidence: active.slice(0, 15).map(([u, i]) => ({ label: `${i.type} — ${i.source}`, value: u })),
      explanation:
        "Executable resources (scripts, stylesheets, frames, API calls) are referenced over plain HTTP. A network attacker can replace them and gain full control of the page, including the wallet connection." +
        (mixed ? " Modern browsers block most active mixed content, which may also break functionality." : ""),
      impact: "Script injection via network interception.",
      remediation: "Load every resource over https:// (or protocol-relative to an HTTPS page), self-host critical scripts, and add Subresource Integrity (integrity=) for third-party scripts. `upgrade-insecure-requests` in CSP is a useful safety net.",
      references: ["https://developer.mozilla.org/en-US/docs/Web/Security/Mixed_content"],
    });
  }
  if (passive.length) {
    f.push({
      ruleId: "transport.insecure-passive",
      title: mixed ? "Mixed content: images/media loaded over HTTP" : "Third-party images/media loaded over HTTP",
      severity: "Low",
      confidence: "High",
      classification: "Confirmed",
      affected,
      evidence: passive.slice(0, 15).map(([u, i]) => ({ label: `${i.type} — ${i.source}`, value: u })),
      explanation: "Passive resources are fetched without TLS; they can be observed or swapped (e.g. a fake token logo or misleading UI image).",
      impact: "Content spoofing and privacy leakage.",
      remediation: "Serve all images and media over HTTPS.",
    });
  }

  // Forms submitting over HTTP.
  const forms = htmlResourceUrls(html, page).filter((r) => r.tag === "form" && r.url.startsWith("http:"));
  if (forms.length) {
    f.push({
      ruleId: "transport.insecure-form",
      title: "Form submits data over unencrypted HTTP",
      severity: "Medium",
      confidence: "High",
      classification: "Confirmed",
      affected,
      evidence: forms.slice(0, 10).map((r) => ({ label: "<form action>", value: r.url })),
      explanation: "A form posts user input to an http:// endpoint, exposing it to interception and modification.",
      impact: "Disclosure or tampering of submitted data.",
      remediation: "Use https:// form actions only.",
    });
  }
  return f;
};
