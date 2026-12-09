import { CLASSIFICATIONS, SEVERITIES, type Finding, type Scan } from "../scanner/types";

/**
 * Renders a completed scan as Markdown that both people and coding agents can work from.
 * Pure and client-safe: it only formats data already in the report, and adds nothing to it.
 * Evidence values were redacted by the scanner before they reached the report.
 */

export type AgentId = "claude-code" | "cursor" | "antigravity";

export const AGENTS: { id: AgentId; name: string; hint: string }[] = [
  { id: "claude-code", name: "Claude Code", hint: "Paste into Claude Code in the DApp's repository." },
  { id: "cursor", name: "Cursor", hint: "Paste into Cursor's Agent chat with the DApp's repository open." },
  { id: "antigravity", name: "Antigravity", hint: "Paste into an Antigravity agent with the DApp's workspace open." },
];

const SEV_RANK = Object.fromEntries(SEVERITIES.map((s, i) => [s, i])) as Record<Finding["severity"], number>;

/** A fence longer than any run of backticks inside the value, so evidence can never break out of its block. */
function fence(value: string, lang = "text"): string {
  const longest = Math.max(0, ...[...value.matchAll(/`+/g)].map((m) => m[0].length));
  const f = "`".repeat(Math.max(3, longest + 1));
  return `${f}${lang}\n${value}\n${f}`;
}

/** Escapes characters that would change Markdown structure in inline text or table cells. */
function inline(v: string): string {
  return v.replace(/\\/g, "\\\\").replace(/\|/g, "\\|").replace(/\r?\n/g, " ").replace(/([*_`[\]<>])/g, "\\$1");
}

function yamlString(v: string): string {
  return JSON.stringify(v);
}

const iso = (ms?: number) => (ms ? new Date(ms).toISOString() : "unknown");

export function sortFindings(findings: Finding[]): Finding[] {
  return [...findings].sort((a, b) => SEV_RANK[a.severity] - SEV_RANK[b.severity] || CLASSIFICATIONS.indexOf(a.classification) - CLASSIFICATIONS.indexOf(b.classification));
}

export function scanToMarkdown(scan: Scan): string {
  const risk = scan.risk;
  const meta = scan.metadata;
  const findings = sortFindings(scan.findings);
  const out: string[] = [];

  out.push(
    "---",
    `tool: Krypty`,
    `report_format: krypty-markdown/1`,
    `scan_id: ${yamlString(scan.id)}`,
    `target: ${yamlString(scan.target)}`,
    `final_url: ${yamlString(meta?.finalUrl ?? scan.target)}`,
    `status: ${scan.status}`,
    `started_at: ${iso(scan.startedAt ?? scan.createdAt)}`,
    `finished_at: ${iso(scan.finishedAt)}`,
    `risk_score: ${risk?.score ?? "null"}`,
    `risk_rating: ${risk?.rating ?? "null"}`,
    `finding_counts: { ${SEVERITIES.map((s) => `${s.toLowerCase()}: ${risk?.counts[s] ?? 0}`).join(", ")} }`,
    `chain: ${scan.web3 ? yamlString(`${scan.web3.chainName} (${scan.web3.chainId})`) : "null"}`,
    `scan_mode: passive`,
    "---",
    "",
    `# Krypty security report: ${inline(scan.target)}`,
    "",
    "Krypty ran a passive scan: it read the site's HTTP responses and JavaScript, rendered it in a sandboxed browser, and answered wallet requests with a synthetic account while rejecting every signature and transaction. It did not send exploit payloads, submit forms, or sign anything.",
    "",
    "## Summary",
    "",
    `- **Risk score:** ${risk ? `${risk.score}/100 (${risk.rating})` : "not available"}`,
    `- **Findings:** ${findings.length}${risk ? ` (${SEVERITIES.filter((s) => risk.counts[s]).map((s) => `${risk.counts[s]} ${s}`).join(", ") || "none"})` : ""}`,
    `- **Confirmed findings:** ${findings.filter((f) => f.classification === "Confirmed").length}`,
  );
  if (meta) {
    out.push(
      `- **HTTP status:** ${meta.httpStatus ?? "unknown"}`,
      `- **Assets analysed:** ${meta.assetsAnalysed} (${(meta.assetBytes / 1024).toFixed(0)} KB)`,
      `- **Browser:** ${meta.browserUsed ? "sandboxed Chromium" : "not available (static analysis only)"}`,
    );
  }
  out.push("");

  out.push(
    "## How to read this report",
    "",
    "- **Severity** (Critical, High, Medium, Low, Informational) is the impact if the issue is real.",
    "- **Classification** says how sure Krypty is that it is real:",
    "  - `Confirmed`: directly observed in a response or in runtime behaviour.",
    "  - `Likely`: strong evidence, but the impact depends on context Krypty cannot see.",
    "  - `Heuristic`: a code pattern only. It may be dead code or a library. It needs manual review before being treated as a vulnerability.",
    "  - `Observation`: informational. Not a weakness by itself.",
    "- **Confidence** (High, Medium, Low) rates the evidence behind the classification.",
    "",
  );

  out.push("## Findings", "");
  if (!findings.length) out.push("No findings. This does not prove the site is secure; see the limitations below.", "");
  findings.forEach((f, i) => {
    out.push(
      `### ${i + 1}. [${f.severity}] ${inline(f.title)}`,
      "",
      `| Field | Value |`,
      `| --- | --- |`,
      `| Rule | \`${f.ruleId}\` |`,
      `| Category | ${inline(f.category)} |`,
      `| Severity | ${f.severity} |`,
      `| Classification | ${f.classification} |`,
      `| Confidence | ${f.confidence} |`,
      `| Affected | ${inline(f.affected)} |`,
      "",
      `**What it means.** ${f.explanation}`,
      "",
      `**Impact.** ${f.impact}`,
      "",
      `**Fix.** ${f.remediation}`,
      "",
      "**Evidence**",
      "",
    );
    for (const e of f.evidence) {
      out.push(`- ${inline(e.label)}${e.location ? ` (at ${inline(e.location)})` : ""}`, "", fence(e.value), "");
    }
    if (f.references.length) out.push("**References**", "", ...f.references.map((r) => `- <${r}>`), "");
  });

  const w = scan.web3;
  if (w) {
    out.push("## Wallet requests (decoded)", "");
    out.push(`Chain used for decoding and lookups: ${w.chainName} (${w.chainId}). Reason: ${w.chainReason}.`, "");
    if (w.interaction.length) out.push("Interactions Krypty performed to reach the wallet flow:", "", ...w.interaction.map((x) => `- ${inline(x)}`), "");
    if (!w.decodedRequests.length) out.push("The page made no wallet requests during the scan.", "");
    w.decodedRequests.forEach((d, i) => {
      out.push(`### W${i + 1}. \`${d.method}\` (${d.kind}) at +${d.atMs}ms${d.userGesture ? ", after a user action" : ", without a user action"}`, "", d.summary, "");
      if (d.fields.length) out.push(...d.fields.map((x) => `- **${inline(x.label)}:** ${inline(x.value)}`), "");
      if (d.counterparties.length) out.push("Counterparties:", "", ...d.counterparties.map((c) => `- ${inline(c.role)}: \`${c.address}\``), "");
      if (d.flags.length) out.push("Flags:", "", ...d.flags.map((x) => `- \`${x.id}\`: ${inline(x.text)}`), "");
    });

    out.push("## Contracts", "");
    if (!w.contracts.length) out.push(w.contractLookup === "skipped" ? "No contract lookups were made." : "No contracts were found.", "");
    else {
      out.push("| Address | Label | Seen in | Code | Verified | Proxy / admin | Owner |", "| --- | --- | --- | --- | --- | --- | --- |");
      for (const c of w.contracts) {
        const proxy = c.proxy ? `${c.proxy.standard}${c.proxy.implementation ? ` → \`${c.proxy.implementation}\`` : ""}${c.proxy.admin ? `; admin \`${c.proxy.admin}\` (${c.proxy.adminController?.type ?? "unknown"})` : ""}` : "no";
        const owner = c.owner ? `\`${c.owner}\` (${c.ownerController?.type ?? "unknown"})` : "-";
        out.push(
          `| \`${c.address}\` | ${inline(c.label ?? "-")} | ${c.origin} | ${c.isContract === null ? "unknown" : c.isContract ? "yes" : "no"} | ${c.verification.status}${c.verification.by.length ? ` (${c.verification.by.join(", ")})` : ""} | ${proxy} | ${owner} |`,
        );
      }
      out.push("");
    }
  }

  if (meta?.limitations.length) out.push("## Limitations", "", ...meta.limitations.map((l) => `- ${l}`), "");

  out.push(
    "## Instructions for AI coding agents",
    "",
    "You are reading a Krypty passive security report for a Web3 DApp. If you have access to the DApp's source code:",
    "",
    "1. Work through the findings in the order above (most severe first). Prefer `Confirmed` and `Likely` findings.",
    "2. For each finding, locate the code or configuration it refers to (the `Affected` field and the evidence point to it). If you cannot find it, say so rather than guessing.",
    "3. Treat `Heuristic` and `Observation` findings as leads. Confirm them in the source before changing code, and report the ones that turn out to be false positives.",
    "4. Apply the fix described under **Fix**, keeping changes small and reviewable. Do not change unrelated code.",
    "5. Evidence that looks like a secret has been redacted by Krypty. If a finding reports an exposed secret, the real value is in the codebase or build: remove it from client code and tell the user it must be rotated. Never print or commit secrets.",
    "6. Do not run exploits, send transactions, or sign anything to test a fix. Re-run a Krypty scan after deploying to confirm.",
    "7. Finish with a short summary: what you fixed, what you could not reproduce, and what needs a human decision (for example contract ownership or upgrade keys).",
    "",
    "---",
    "",
    `Generated by Krypty, a product of the CSEC ASTU Blockchain Team. Scan ${scan.id}.`,
    "",
  );
  return out.join("\n");
}

const AGENT_PREAMBLE: Record<AgentId, string> = {
  "claude-code":
    "Use this Krypty security report to fix the issues in this repository. Start by reading the codebase layout, then follow the \"Instructions for AI coding agents\" section at the end of the report. Make a plan with one item per finding before editing.",
  cursor:
    "Use this Krypty security report to fix the issues in the open project. Follow the \"Instructions for AI coding agents\" section at the end of the report. Search the codebase for each affected file or pattern before editing, and keep each change scoped to one finding.",
  antigravity:
    "Use this Krypty security report to fix the issues in this workspace. Create a task list with one task per finding, then follow the \"Instructions for AI coding agents\" section at the end of the report. Verify each fix before marking its task done.",
};

/** The report wrapped in an agent-specific prompt, ready to paste. */
export function agentPrompt(scan: Scan, agent: AgentId): string {
  return `${AGENT_PREAMBLE[agent]}\n\n<krypty_report>\n${scanToMarkdown(scan)}</krypty_report>\n`;
}

export function markdownFilename(scan: Scan): string {
  let host = "target";
  try {
    host = new URL(scan.target).hostname.replace(/[^a-z0-9.-]/gi, "_");
  } catch {}
  return `krypty-${host}-${scan.id.slice(0, 8)}.md`;
}
