"use client";

import Link from "next/link";
import { EvidenceList, Notice } from "./ScanView";
import { useScan } from "@/lib/client/scan-client";
import { CLASSIFICATION_HELP, ClassificationTag, ConfidenceMeter, Label, SeverityBadge } from "./ui";

export function FindingDetail({ scanId, findingId }: { scanId: string; findingId: string }) {
  const { scan, error } = useScan(scanId);
  if (error) return <Notice title="Finding unavailable" body={error} />;
  if (!scan) return <div className="py-24 font-mono text-[13px] text-mute">Loading finding…</div>;
  const f = scan.findings.find((x) => x.id === findingId);
  if (!f) return <Notice title="Finding not found" body="This finding does not exist in the scan." />;
  const idx = scan.findings.indexOf(f);
  const prev = scan.findings[idx - 1];
  const next = scan.findings[idx + 1];

  return (
    <article className="pt-10">
      <div className="flex items-center justify-between font-mono text-[12px] text-mute">
        <Link href={`/dashboard/scan/${scan.id}`} className="hover:text-fg">← Report · {scan.target}</Link>
        <span className="tabular">{idx + 1} / {scan.findings.length}</span>
      </div>

      <header className="mt-8 border-b border-line pb-8">
        <div className="flex flex-wrap items-center gap-3">
          <SeverityBadge severity={f.severity} />
          <span className="text-line-strong">/</span>
          <span className="font-mono text-[11px] uppercase tracking-wider text-dim">{f.category}</span>
        </div>
        <h1 className="mt-4 max-w-[30ch] text-[30px] font-semibold leading-[1.1] tracking-[-0.025em] sm:text-[40px]">{f.title}</h1>
        <p className="mt-4 font-mono text-[12.5px] break-all text-dim">{f.affected}</p>
      </header>

      <div className="grid gap-px border-x border-b border-line bg-line sm:grid-cols-4">
        <Cell label="Severity"><SeverityBadge severity={f.severity} /></Cell>
        <Cell label="Confidence"><ConfidenceMeter value={f.confidence} /></Cell>
        <Cell label="Classification">
          <div className="flex flex-col gap-1.5">
            <ClassificationTag value={f.classification} />
            <span className="text-[11.5px] leading-snug text-mute">{CLASSIFICATION_HELP[f.classification]}</span>
          </div>
        </Cell>
        <Cell label="Rule"><span className="font-mono text-[12px] text-dim">{f.ruleId}</span></Cell>
      </div>

      <div className="mt-12 grid gap-12 lg:grid-cols-[minmax(0,1fr)_minmax(0,1.15fr)]">
        <div className="space-y-10">
          <Section n="01" title="What was detected">
            <p>{f.title}. Detected in <span className="font-mono text-[13px] break-all text-fg">{f.affected}</span>.</p>
          </Section>
          <Section n="02" title="Why it matters">
            <p>{f.explanation}</p>
            <p className="mt-3 border-l-2 border-line-strong pl-3 text-dim"><span className="text-mute">Impact — </span>{f.impact}</p>
          </Section>
          <Section n="04" title="How to fix it">
            <p className="border-l-2 border-lime pl-3 text-fg">{f.remediation}</p>
            {f.references.length > 0 && (
              <ul className="mt-4 space-y-1">
                {f.references.map((r) => (
                  <li key={r}>
                    <a href={r} target="_blank" rel="noreferrer noopener" className="font-mono text-[12px] break-all text-dim underline decoration-line-strong underline-offset-4 hover:text-lime">
                      {r}
                    </a>
                  </li>
                ))}
              </ul>
            )}
          </Section>
        </div>
        <Section n="03" title="Exact evidence">
          <p className="text-[13px] text-mute">Secret values are redacted at detection time and never stored in clear text.</p>
          <EvidenceList f={f} />
        </Section>
      </div>

      <nav className="mt-16 grid gap-px border border-line bg-line sm:grid-cols-2">
        {prev ? (
          <Link href={`/dashboard/scan/${scan.id}/finding/${prev.id}`} className="bg-ink p-5 hover:bg-raise">
            <Label>← Previous</Label>
            <div className="mt-2 truncate text-[14px]">{prev.title}</div>
          </Link>
        ) : <div className="bg-ink p-5" />}
        {next ? (
          <Link href={`/dashboard/scan/${scan.id}/finding/${next.id}`} className="bg-ink p-5 text-right hover:bg-raise">
            <Label>Next →</Label>
            <div className="mt-2 truncate text-[14px]">{next.title}</div>
          </Link>
        ) : <div className="bg-ink p-5" />}
      </nav>
    </article>
  );
}

function Cell({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="bg-ink p-5">
      <Label>{label}</Label>
      <div className="mt-3">{children}</div>
    </div>
  );
}

function Section({ n, title, children }: { n: string; title: string; children: React.ReactNode }) {
  return (
    <section>
      <div className="flex items-baseline gap-3 border-b border-line pb-2">
        <span className="font-mono text-[12px] text-lime">{n}</span>
        <h2 className="text-[17px] font-medium tracking-tight">{title}</h2>
      </div>
      <div className="mt-4 text-[14.5px] leading-relaxed text-dim">{children}</div>
    </section>
  );
}
