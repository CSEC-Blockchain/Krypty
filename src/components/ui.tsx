import type { Classification, Confidence, Severity } from "@/lib/scanner/types";

export const SEV_COLOR: Record<Severity, string> = {
  Critical: "var(--color-sev-critical)",
  High: "var(--color-sev-high)",
  Medium: "var(--color-sev-medium)",
  Low: "var(--color-sev-low)",
  Informational: "var(--color-sev-info)",
};

export function SeverityBadge({ severity, compact = false }: { severity: Severity; compact?: boolean }) {
  return (
    <span className="inline-flex items-center gap-1.5 font-mono text-[11px] uppercase tracking-wider" style={{ color: SEV_COLOR[severity] }}>
      <span className="h-2 w-2" style={{ background: SEV_COLOR[severity] }} />
      {compact && severity === "Informational" ? "Info" : severity}
    </span>
  );
}

export function Tag({ children, tone = "default", title }: { children: React.ReactNode; tone?: "default" | "lime" | "warn"; title?: string }) {
  const cls =
    tone === "lime" ? "border-lime/40 text-lime" : tone === "warn" ? "border-sev-medium/40 text-sev-medium" : "border-line-strong text-dim";
  return (
    <span title={title} className={`inline-flex items-center border px-1.5 py-[1px] font-mono text-[10.5px] uppercase tracking-wider ${cls}`}>
      {children}
    </span>
  );
}

export const CLASSIFICATION_HELP: Record<Classification, string> = {
  Confirmed: "Directly observed fact in the response or served code.",
  Likely: "Strong evidence; real-world impact depends on context Krypty cannot observe.",
  Heuristic: "Code-pattern observation. Requires manual review — not proof of exploitability.",
  Observation: "Informational signal, not a weakness by itself.",
};

export function ClassificationTag({ value }: { value: Classification }) {
  return (
    <Tag tone={value === "Confirmed" ? "lime" : value === "Heuristic" ? "warn" : "default"} title={CLASSIFICATION_HELP[value]}>
      {value}
    </Tag>
  );
}

export function ConfidenceMeter({ value }: { value: Confidence }) {
  const n = value === "High" ? 3 : value === "Medium" ? 2 : 1;
  return (
    <span className="inline-flex items-center gap-1.5 font-mono text-[11px] uppercase tracking-wider text-dim" title={`${value} confidence`}>
      <span className="flex gap-[2px]">
        {[1, 2, 3].map((i) => (
          <span key={i} className={`h-2.5 w-[3px] ${i <= n ? "bg-fg" : "bg-line-strong"}`} />
        ))}
      </span>
      {value}
    </span>
  );
}

export function Label({ children }: { children: React.ReactNode }) {
  return <div className="font-mono text-[11px] uppercase tracking-[0.12em] text-mute">{children}</div>;
}

export function riskColor(score: number): string {
  if (score >= 75) return "var(--color-sev-critical)";
  if (score >= 50) return "var(--color-sev-high)";
  if (score >= 25) return "var(--color-sev-medium)";
  if (score >= 8) return "var(--color-sev-low)";
  return "var(--color-lime)";
}

export function timeAgo(ts: number): string {
  const s = Math.round((Date.now() - ts) / 1000);
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.round(s / 60)}m ago`;
  return `${Math.round(s / 3600)}h ago`;
}
