"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import type { ScanSummary, Severity } from "@/lib/scanner/types";
import { SEVERITIES } from "@/lib/scanner/types";
import { Label, SEV_COLOR, riskColor, timeAgo } from "./ui";

export function RecentScans() {
  const [scans, setScans] = useState<ScanSummary[] | null>(null);

  useEffect(() => {
    let alive = true;
    const load = () =>
      fetch("/api/scans", { cache: "no-store" })
        .then((r) => r.json())
        .then((d: { scans: ScanSummary[] }) => alive && setScans(d.scans))
        .catch(() => alive && setScans([]));
    void load();
    const t = setInterval(load, 3000);
    return () => {
      alive = false;
      clearInterval(t);
    };
  }, []);

  const done = (scans ?? []).filter((s) => s.status === "completed");
  const totals = Object.fromEntries(SEVERITIES.map((s) => [s, 0])) as Record<Severity, number>;
  for (const s of done) for (const sev of SEVERITIES) totals[sev] += s.risk?.counts[sev] ?? 0;
  const avg = done.length ? Math.round(done.reduce((a, s) => a + (s.risk?.score ?? 0), 0) / done.length) : null;
  const totalFindings = SEVERITIES.reduce((a, s) => a + totals[s], 0);

  return (
    <div className="grid gap-px border border-line bg-line lg:grid-cols-[minmax(0,1fr)_minmax(0,2fr)]">
      {/* Overview */}
      <section className="bg-ink p-6">
        <Label>Security overview</Label>
        <div className="mt-6 grid grid-cols-3 gap-4">
          <Stat value={scans === null ? "—" : String(done.length)} label="Scans completed" />
          <Stat value={scans === null ? "—" : String(totalFindings)} label="Findings" />
          <Stat value={avg === null ? "—" : String(avg)} label="Avg risk" color={avg === null ? undefined : riskColor(avg)} />
        </div>
        <div className="mt-8">
          <div className="flex h-2 w-full overflow-hidden bg-raise">
            {totalFindings > 0 &&
              SEVERITIES.map((s) => (totals[s] ? <div key={s} style={{ width: `${(totals[s] / totalFindings) * 100}%`, background: SEV_COLOR[s] }} /> : null))}
          </div>
          <ul className="mt-4 space-y-2">
            {SEVERITIES.map((s) => (
              <li key={s} className="flex items-center justify-between text-[13px]">
                <span className="flex items-center gap-2 text-dim">
                  <span className="h-2 w-2" style={{ background: SEV_COLOR[s] }} />
                  {s}
                </span>
                <span className="tabular font-mono text-fg">{totals[s]}</span>
              </li>
            ))}
          </ul>
        </div>
      </section>

      {/* Recent scans */}
      <section className="bg-ink p-6">
        <div className="flex items-center justify-between">
          <Label>Recent scans</Label>
          <span className="font-mono text-[11px] text-mute">in-memory · resets on restart</span>
        </div>
        {scans === null ? (
          <p className="mt-6 text-[13px] text-mute">Loading…</p>
        ) : scans.length === 0 ? (
          <div className="mt-6 border border-dashed border-line-strong p-8 text-center">
            <p className="text-[14px] text-dim">No scans yet.</p>
            <p className="mt-1 text-[13px] text-mute">Enter an authorized DApp URL above to run your first scan.</p>
          </div>
        ) : (
          <ul className="mt-4 divide-y divide-line">
            {scans.slice(0, 12).map((s) => (
              <li key={s.id}>
                <Link href={`/scan/${s.id}`} className="group grid grid-cols-[3rem_minmax(0,1fr)_auto] items-center gap-4 py-3">
                  <span className="tabular font-mono text-[22px] font-medium leading-none" style={{ color: s.risk ? riskColor(s.risk.score) : "var(--color-mute)" }}>
                    {s.status === "completed" ? s.risk?.score : s.status === "failed" ? "×" : "··"}
                  </span>
                  <span className="min-w-0">
                    <span className="block truncate font-mono text-[13px] text-fg group-hover:text-lime">{s.target}</span>
                    <span className="block truncate text-[12px] text-mute">
                      {s.status === "completed"
                        ? `${s.findingCount} findings · ${s.risk?.rating} risk`
                        : s.status === "failed"
                          ? s.error
                          : "Scanning…"}
                    </span>
                  </span>
                  <span className="text-right font-mono text-[11px] text-mute">{timeAgo(s.createdAt)}</span>
                </Link>
              </li>
            ))}
          </ul>
        )}
      </section>
    </div>
  );
}

function Stat({ value, label, color }: { value: string; label: string; color?: string }) {
  return (
    <div>
      <div className="tabular text-[34px] font-semibold leading-none tracking-tight" style={{ color }}>
        {value}
      </div>
      <div className="mt-2 text-[12px] text-mute">{label}</div>
    </div>
  );
}
