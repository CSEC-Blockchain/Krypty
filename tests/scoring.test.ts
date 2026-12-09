import { describe, expect, it } from "vitest";
import { scoreFindings } from "@/lib/scanner/scoring";
import type { Confidence, Finding, Severity } from "@/lib/scanner/types";

let n = 0;
function finding(severity: Severity, confidence: Confidence, classification: Finding["classification"] = "Confirmed"): Finding {
  return {
    id: `f${n++}`,
    checkId: "headers",
    ruleId: "test.rule",
    title: "t",
    severity,
    category: "Security Headers",
    confidence,
    classification,
    evidence: [{ label: "l", value: "v" }],
    explanation: "e",
    impact: "i",
    remediation: "r",
    affected: "https://dapp.example.com/",
    references: [],
  };
}

describe("scoreFindings", () => {
  it("scores empty input 0 / Minimal", () => {
    const r = scoreFindings([]);
    expect(r.score).toBe(0);
    expect(r.rating).toBe("Minimal");
    expect(Object.values(r.counts).every((c) => c === 0)).toBe(true);
  });

  it("scores a single High-confidence Critical at >= 75 and rates it Critical", () => {
    const r = scoreFindings([finding("Critical", "High")]);
    expect(r.score).toBeGreaterThanOrEqual(75);
    expect(r.rating).toBe("Critical");
  });

  it("weighs heuristics less than confirmed findings of the same severity", () => {
    const confirmed = scoreFindings([finding("High", "High", "Confirmed")]);
    const heuristic = scoreFindings([finding("High", "Low", "Heuristic")]);
    expect(heuristic.score).toBeLessThan(confirmed.score);
  });

  it("counts findings per severity", () => {
    const r = scoreFindings([finding("Critical", "High"), finding("High", "High"), finding("High", "Low"), finding("Low", "High"), finding("Informational", "High")]);
    expect(r.counts).toEqual({ Critical: 1, High: 2, Medium: 0, Low: 1, Informational: 1 });
  });

  it("keeps the score within 0-100 and saturating", () => {
    const many = Array.from({ length: 50 }, () => finding("Low", "High"));
    const r = scoreFindings(many);
    expect(r.score).toBeLessThanOrEqual(100);
    expect(r.score).toBeGreaterThan(0);
  });
});
