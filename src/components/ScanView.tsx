"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { CHECKS, SEVERITIES, type Finding, type Scan } from "@/lib/scanner/types";
import { ClassificationTag, ConfidenceMeter, Label, SEV_COLOR, SeverityBadge, riskColor } from "./ui";

export function useScan(id: string) {
  const [scan, setScan] = useState<Scan | null>(null);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    let alive = true;
    let timer: ReturnType<typeof setTimeout>;
    const load = async () => {
      try {
        const res = await fetch(`/api/scans/${id}`, { cache: "no-store" });
        const data = (await res.json()) as { scan?: Scan; error?: string };
        if (!alive) return;
        if (!res.ok || !data.scan) {
          setError(data.error ?? `Request failed (${res.status})`);
          return;
        }
        setScan(data.scan);
        if (data.scan.status === "queued" || data.scan.status === "running") timer = setTimeout(load, 600);
      } catch {
        if (alive) timer = setTimeout(load, 1500);
      }
    };
    void load();
    return () => {
      alive = false;
      clearTimeout(timer);
    };
  }, [id]);
  return { scan, error };
}

export function ScanView({ id }: { id: string }) {
  const { scan, error } = useScan(id);
  if (error) return <Notice title="Scan unavailable" body={error} />;
  if (!scan) return <div className="py-24 font-mono text-[13px] text-mute">Loading scan…</div>;
  return (
    <div className="pt-10">
      <TargetHeader scan={scan} />
      {scan.status === "completed" ? <Report scan={scan} /> : <Progress scan={scan} />}
    </div>
  );
}

function TargetHeader({ scan }: { scan: Scan }) {
  const statusColor = scan.status === "completed" ? "text-lime" : scan.status === "failed" ? "text-sev-critical" : "text-sev-medium";
  return (
    <div className="flex flex-col gap-4 border-b border-line pb-8 sm:flex-row sm:items-end sm:justify-between">
      <div className="min-w-0">
        <Link href="/" className="font-mono text-[12px] text-mute hover:text-fg">← Dashboard</Link>
        <h1 className="mt-4 truncate font-mono text-[22px] tracking-tight sm:text-[28px]">{scan.target}</h1>
        <div className="mt-2 flex flex-wrap items-center gap-x-4 gap-y-1 text-[12px] text-mute">
          <span className={`flex items-center gap-1.5 font-mono uppercase tracking-wider ${statusColor}`}>
            {(scan.status === "running" || scan.status === "queued") && <span className="pulse-dot h-1.5 w-1.5 bg-current" />}
            {scan.status}
          </span>
          <span>Started {new Date(scan.createdAt).toLocaleTimeString()}</span>
          {scan.finishedAt && scan.startedAt && <span>Duration {((scan.finishedAt - scan.startedAt) / 1000).toFixed(1)}s</span>}
          <span className="font-mono">id {scan.id.slice(0, 8)}</span>
        </div>
      </div>
      {scan.status === "completed" && (
        <Link href="/" className="self-start border border-line-strong px-4 py-2 text-[13px] text-dim hover:border-lime/60 hover:text-fg sm:self-auto">
          New scan
        </Link>
      )}
    </div>
  );
}

/* ---------------------------------------------------------------- progress */

function Progress({ scan }: { scan: Scan }) {
  const doneStages = scan.stages.filter((s) => s.status === "done" || s.status === "skipped").length;
  const pct = Math.round(((doneStages + scan.checksCompleted.length / CHECKS.length) / (scan.stages.length + 1)) * 100);
  const failed = scan.status === "failed";
  return (
    <div className="grid gap-px border-x border-b border-line bg-line lg:grid-cols-[minmax(0,1.4fr)_minmax(0,1fr)]">
      <section className="bg-ink p-6 sm:p-8">
        <div className="flex items-baseline justify-between">
          <Label>{failed ? "Scan failed" : "Scanning"}</Label>
          <span className="tabular font-mono text-[13px] text-dim">{failed ? "—" : `${pct}%`}</span>
        </div>
        <div className="relative mt-4 h-[3px] overflow-hidden bg-raise">
          <div className="absolute inset-y-0 left-0 transition-[width] duration-500" style={{ width: `${failed ? 100 : pct}%`, background: failed ? "var(--color-sev-critical)" : "var(--color-lime)" }} />
          {!failed && <div className="sweep absolute inset-y-0 w-1/4 bg-gradient-to-r from-transparent via-white/30 to-transparent" />}
        </div>
        {failed && (
          <div role="alert" className="mt-6 border-l-2 border-sev-critical bg-sev-critical/5 p-4">
            <div className="text-[14px] font-medium text-sev-critical">The scan did not complete</div>
            <p className="mt-1 font-mono text-[13px] break-words text-dim">{scan.error}</p>
            <Link href="/" className="mt-4 inline-block text-[13px] text-fg underline decoration-line-strong underline-offset-4 hover:decoration-lime">
              Try another target
            </Link>
          </div>
        )}
        <ol className="mt-8 space-y-0">
          {scan.stages.map((s, i) => (
            <li key={s.id} className="grid grid-cols-[2rem_minmax(0,1fr)_auto] items-start gap-3 border-t border-line py-3.5">
              <span className="font-mono text-[12px] text-mute">{String(i + 1).padStart(2, "0")}</span>
              <span className="min-w-0">
                <span className={`block text-[14px] ${s.status === "pending" ? "text-mute" : "text-fg"}`}>{s.label}</span>
                {s.detail && <span className="mt-0.5 block truncate font-mono text-[12px] text-mute">{s.detail}</span>}
              </span>
              <StageStatus status={s.status} />
            </li>
          ))}
        </ol>
      </section>
      <section className="bg-ink p-6 sm:p-8">
        <Label>Checks completed · {scan.checksCompleted.length}/{CHECKS.length}</Label>
        <ul className="mt-6 grid grid-cols-1 gap-px bg-line sm:grid-cols-2 lg:grid-cols-1">
          {CHECKS.map((c) => {
            const done = scan.checksCompleted.includes(c.id);
            const count = scan.findings.filter((f) => f.checkId === c.id).length;
            return (
              <li key={c.id} className="flex items-center justify-between bg-ink py-3">
                <span className={`flex items-center gap-3 text-[14px] ${done ? "text-fg" : "text-mute"}`}>
                  <span className={`h-2 w-2 ${done ? "bg-lime" : "border border-line-strong"}`} />
                  {c.name}
                </span>
                <span className="font-mono text-[12px] text-mute">{done ? `${count} finding${count === 1 ? "" : "s"}` : "—"}</span>
              </li>
            );
          })}
        </ul>
        <p className="mt-8 text-[12px] leading-relaxed text-mute">
          Every request — including redirects and subresources loaded by the page — is re-validated against the destination policy.
          The injected wallet provider rejects every signing and transaction request.
        </p>
      </section>
    </div>
  );
}

function StageStatus({ status }: { status: Scan["stages"][number]["status"] }) {
  const map = {
    pending: ["text-mute", "pending"],
    running: ["text-sev-medium", "running"],
    done: ["text-lime", "done"],
    skipped: ["text-dim", "skipped"],
    failed: ["text-sev-critical", "failed"],
  } as const;
  const [cls, text] = map[status];
  return (
    <span className={`flex items-center gap-1.5 font-mono text-[11px] uppercase tracking-wider ${cls}`}>
      {status === "running" && <span className="pulse-dot h-1.5 w-1.5 bg-current" />}
      {text}
    </span>
  );
}

/* ------------------------------------------------------------------ report */

function Report({ scan }: { scan: Scan }) {
  const risk = scan.risk!;
  const meta = scan.metadata!;
  const total = scan.findings.length;
  const highConfidence = scan.findings.filter((f) => f.confidence === "High" && f.severity !== "Informational").length;
  const [filter, setFilter] = useState<string>("all");
  const shown = filter === "all" ? scan.findings : scan.findings.filter((f) => f.severity === filter);
  return (
    <>
      {/* Score + breakdown */}
      <div className="grid gap-px border-x border-b border-line bg-line md:grid-cols-[minmax(0,1fr)_minmax(0,1.6fr)]">
        <section className="bg-ink p-6 sm:p-8">
          <Label>Overall risk score</Label>
          <div className="mt-4 flex items-end gap-3">
            <span className="tabular text-[96px] font-semibold leading-[0.85] tracking-[-0.05em]" style={{ color: riskColor(risk.score) }}>
              {risk.score}
            </span>
            <span className="pb-2 font-mono text-[14px] text-mute">/100</span>
          </div>
          <div className="mt-4 text-[15px]">
            <span style={{ color: riskColor(risk.score) }}>{risk.rating}</span>
            <span className="text-dim"> risk · {total} finding{total === 1 ? "" : "s"} · {highConfidence} high-confidence</span>
          </div>
          {total === 0 && (
            <p className="mt-4 border-l-2 border-lime pl-3 text-[13px] text-dim">
              No issues detected by the six passive checks. This is not a guarantee of security — see scan limitations.
            </p>
          )}
        </section>
        <section className="bg-ink p-6 sm:p-8">
          <Label>Severity breakdown</Label>
          <div className="mt-5 grid grid-cols-5 gap-px bg-line">
            {SEVERITIES.map((s) => (
              <button
                key={s}
                onClick={() => setFilter(filter === s ? "all" : s)}
                className={`bg-ink p-3 text-left transition hover:bg-raise ${filter === s ? "outline outline-1 -outline-offset-1 outline-lime/60" : ""}`}
              >
                <div className="tabular text-[28px] font-semibold leading-none" style={{ color: risk.counts[s] ? SEV_COLOR[s] : "var(--color-line-strong)" }}>
                  {risk.counts[s]}
                </div>
                <div className="mt-2 truncate text-[11px] text-mute">{s === "Informational" ? "Info" : s}</div>
              </button>
            ))}
          </div>
          <div className="mt-5 flex h-2 overflow-hidden bg-raise">
            {total > 0 && SEVERITIES.map((s) => (risk.counts[s] ? <div key={s} style={{ width: `${(risk.counts[s] / total) * 100}%`, background: SEV_COLOR[s] }} /> : null))}
          </div>
          <dl className="mt-6 grid grid-cols-2 gap-x-6 gap-y-3 text-[12px] sm:grid-cols-4">
            <Meta k="HTTP status" v={String(meta.httpStatus ?? "—")} />
            <Meta k="Assets analysed" v={`${meta.assetsAnalysed} · ${(meta.assetBytes / 1024).toFixed(0)} KB`} />
            <Meta k="Requests" v={`${meta.requestsObserved} · ${meta.requestsBlocked} blocked`} />
            <Meta k="Browser" v={meta.browserUsed ? "Chromium (sandboxed)" : "static fallback"} />
          </dl>
        </section>
      </div>

      {/* Findings by category */}
      <div className="mt-12 flex items-end justify-between">
        <Label>Findings by category{filter !== "all" ? ` · ${filter}` : ""}</Label>
        {filter !== "all" && (
          <button onClick={() => setFilter("all")} className="font-mono text-[11px] text-mute hover:text-fg">
            clear filter ×
          </button>
        )}
      </div>
      <div className="mt-4 space-y-10">
        {CHECKS.map((c) => {
          const items = shown.filter((f) => f.checkId === c.id);
          return (
            <section key={c.id}>
              <div className="flex items-baseline justify-between border-b border-line-strong pb-2">
                <h2 className="text-[18px] font-medium tracking-tight">{c.category}</h2>
                <span className="font-mono text-[12px] text-mute">{items.length}</span>
              </div>
              {items.length === 0 ? (
                <p className="py-4 text-[13px] text-mute">{filter === "all" ? "No findings for this check." : "No findings at this severity."}</p>
              ) : (
                <ul className="divide-y divide-line">
                  {items.map((f) => (
                    <FindingRow key={f.id} f={f} scanId={scan.id} />
                  ))}
                </ul>
              )}
            </section>
          );
        })}
      </div>

      {/* Metadata */}
      <div className="mt-14 grid gap-px border border-line bg-line md:grid-cols-2">
        <section className="bg-ink p-6">
          <Label>Target information</Label>
          <dl className="mt-4 space-y-2.5 text-[13px]">
            <Row k="Requested" v={scan.target} />
            <Row k="Final URL" v={meta.finalUrl ?? "—"} />
            <Row k="Host" v={meta.targetHost} />
            <Row k="Remote address" v={meta.remoteAddress ?? "—"} />
            <Row k="Redirects" v={meta.redirectChain.length ? meta.redirectChain.map((r) => `${r.status} → ${r.location}`).join("\n") : "none"} />
          </dl>
        </section>
        <section className="bg-ink p-6">
          <Label>Scan limitations</Label>
          <ul className="mt-4 space-y-2 text-[13px] leading-relaxed text-dim">
            {meta.limitations.map((l) => (
              <li key={l} className="flex gap-2">
                <span className="text-mute">—</span>
                <span className="break-words">{l}</span>
              </li>
            ))}
          </ul>
        </section>
      </div>
    </>
  );
}

function FindingRow({ f, scanId }: { f: Finding; scanId: string }) {
  const [open, setOpen] = useState(false);
  return (
    <li>
      <button onClick={() => setOpen(!open)} aria-expanded={open} className="group grid w-full grid-cols-[6.5rem_minmax(0,1fr)_auto] items-center gap-4 py-3.5 text-left">
        <SeverityBadge severity={f.severity} compact />
        <span className="min-w-0">
          <span className="block truncate text-[14px] text-fg group-hover:text-lime">{f.title}</span>
          <span className="block truncate font-mono text-[11.5px] text-mute">{f.affected}</span>
        </span>
        <span className="hidden items-center gap-3 sm:flex">
          <ClassificationTag value={f.classification} />
          <ConfidenceMeter value={f.confidence} />
          <span className="font-mono text-[12px] text-mute">{open ? "−" : "+"}</span>
        </span>
      </button>
      {open && (
        <div className="mb-4 grid gap-6 border-l border-line-strong pl-5 md:grid-cols-2">
          <div>
            <Label>Why it matters</Label>
            <p className="mt-2 text-[13.5px] leading-relaxed text-dim">{f.explanation}</p>
            <div className="mt-4">
              <Label>Fix</Label>
              <p className="mt-2 text-[13.5px] leading-relaxed text-dim">{f.remediation}</p>
            </div>
          </div>
          <div className="min-w-0">
            <Label>Evidence</Label>
            <EvidenceList f={f} max={2} />
            <Link href={`/scan/${scanId}/finding/${f.id}`} className="mt-3 inline-block font-mono text-[12px] text-lime hover:underline">
              Full finding detail →
            </Link>
          </div>
        </div>
      )}
    </li>
  );
}

export function EvidenceList({ f, max }: { f: Finding; max?: number }) {
  const items = max ? f.evidence.slice(0, max) : f.evidence;
  return (
    <div className="mt-2 space-y-2">
      {items.map((e, i) => (
        <div key={i} className="border border-line bg-panel">
          <div className="flex items-center justify-between gap-3 border-b border-line px-3 py-1.5">
            <span className="truncate font-mono text-[11px] text-mute">{e.label}</span>
            {e.location && <span className="truncate font-mono text-[11px] text-dim" title={e.location}>{e.location.replace(/^https?:\/\//, "")}</span>}
          </div>
          <pre className="overflow-x-auto px-3 py-2.5 font-mono text-[12px] leading-relaxed whitespace-pre-wrap break-all text-fg">{e.value}</pre>
        </div>
      ))}
      {max && f.evidence.length > max && <p className="font-mono text-[11px] text-mute">+{f.evidence.length - max} more</p>}
    </div>
  );
}

function Meta({ k, v }: { k: string; v: string }) {
  return (
    <div>
      <dt className="text-mute">{k}</dt>
      <dd className="mt-0.5 font-mono text-dim">{v}</dd>
    </div>
  );
}

function Row({ k, v }: { k: string; v: string }) {
  return (
    <div className="grid grid-cols-[8rem_minmax(0,1fr)] gap-3">
      <dt className="text-mute">{k}</dt>
      <dd className="font-mono text-[12.5px] break-all whitespace-pre-line text-dim">{v}</dd>
    </div>
  );
}

export function Notice({ title, body }: { title: string; body: string }) {
  return (
    <div className="py-24">
      <Label>{title}</Label>
      <p className="mt-3 text-[15px] text-dim">{body}</p>
      <Link href="/" className="mt-6 inline-block text-[13px] text-lime hover:underline">← Back to dashboard</Link>
    </div>
  );
}
