import { createHash } from "node:crypto";
import { CHECKS, findingSchema, type CheckId, type Finding, type RawFinding } from "./types";
import { SEVERITY_ORDER } from "./scoring";
import { scrubTokens } from "./redact";

/** Validates, de-duplicates, scrubs and sorts findings produced by a check. */
export function normalizeFindings(checkId: CheckId, raw: RawFinding[]): Finding[] {
  const category = CHECKS.find((c) => c.id === checkId)!.category;
  const seen = new Map<string, Finding>();
  for (const r of raw) {
    const key = `${checkId}|${r.ruleId}|${r.affected}|${r.evidence[0]?.value ?? ""}`;
    const id = createHash("sha1").update(key).digest("hex").slice(0, 12);
    if (seen.has(id)) continue;
    const finding = findingSchema.parse({
      ...r,
      id,
      checkId,
      category,
      references: r.references ?? [],
      // Defence in depth: scrub any secret-looking material that slipped into evidence.
      evidence: r.evidence.map((e) => ({ ...e, value: scrubTokens(e.value).slice(0, 2000) })),
    });
    seen.set(id, finding);
  }
  return [...seen.values()].sort((a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity]);
}
