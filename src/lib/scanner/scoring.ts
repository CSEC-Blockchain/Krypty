import type { Confidence, Finding, RiskSummary, Severity } from "./types";
import { SEVERITIES } from "./types";

const SEVERITY_WEIGHT: Record<Severity, number> = { Critical: 40, High: 18, Medium: 7, Low: 2, Informational: 0 };
const CONFIDENCE_FACTOR: Record<Confidence, number> = { High: 1, Medium: 0.6, Low: 0.3 };

/**
 * Risk score 0–100 (higher = riskier). Saturating curve so many low findings
 * cannot outweigh a single critical one, and heuristics count less than confirmed facts.
 */
export function scoreFindings(findings: Finding[]): RiskSummary {
  const counts = Object.fromEntries(SEVERITIES.map((s) => [s, 0])) as Record<Severity, number>;
  let load = 0;
  let maxCritical = 0;
  for (const f of findings) {
    counts[f.severity]++;
    load += SEVERITY_WEIGHT[f.severity] * CONFIDENCE_FACTOR[f.confidence];
    if (f.severity === "Critical" && f.confidence === "High") maxCritical = 1;
  }
  let score = Math.round(100 * (1 - Math.exp(-load / 45)));
  if (maxCritical) score = Math.max(score, 75);
  const rating: RiskSummary["rating"] =
    score >= 75 ? "Critical" : score >= 50 ? "High" : score >= 25 ? "Elevated" : score >= 8 ? "Low" : "Minimal";
  return { score, rating, counts };
}

export const SEVERITY_ORDER: Record<Severity, number> = { Critical: 0, High: 1, Medium: 2, Low: 3, Informational: 4 };
