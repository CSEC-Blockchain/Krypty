"use client";

import { useState } from "react";
import type { Scan } from "@/lib/scanner/types";
import { AGENTS, agentPrompt, markdownFilename, scanToMarkdown, type AgentId } from "@/lib/report/markdown";
import { AgentIcon } from "./AgentIcons";
import { Label } from "./ui";

type Done = "download" | "copy" | AgentId | null;

async function copy(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    return false;
  }
}

export function ExportBar({ scan }: { scan: Scan }) {
  const [done, setDone] = useState<Done>(null);
  const [failed, setFailed] = useState(false);
  const flash = (d: Done, ok = true) => {
    setFailed(!ok);
    setDone(d);
    setTimeout(() => setDone((x) => (x === d ? null : x)), 1800);
  };

  const download = () => {
    const blob = new Blob([scanToMarkdown(scan)], { type: "text/markdown;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = markdownFilename(scan);
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    flash("download");
  };

  const btn = "inline-flex items-center gap-2 border border-line-strong px-3 py-2 text-[13px] text-dim transition hover:border-lime/60 hover:text-fg";
  const state = (d: Done, idle: string) => (done === d ? (failed ? "Copy failed" : d === "download" ? "Downloaded" : "Copied") : idle);

  return (
    <section aria-label="Export report" className="mt-8 border border-line bg-ink p-5 sm:p-6">
      <div className="flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
        <div>
          <Label>Export report</Label>
          <p className="mt-1.5 text-[13px] text-mute">Markdown that people and coding agents can read. Secrets in evidence stay redacted.</p>
        </div>
        <div className="flex flex-wrap gap-2">
          <button onClick={download} className={btn}>
            <DownloadIcon />
            {state("download", "Download .md")}
          </button>
          <button onClick={async () => flash("copy", await copy(scanToMarkdown(scan)))} className={btn}>
            <CopyIcon />
            {state("copy", "Copy markdown")}
          </button>
        </div>
      </div>
      <div className="mt-5 border-t border-line pt-4">
        <div className="font-mono text-[11px] uppercase tracking-[0.12em] text-mute">Hand off to an agent</div>
        <div className="mt-3 flex flex-wrap gap-2">
          {AGENTS.map((a) => (
            <button key={a.id} title={a.hint} onClick={async () => flash(a.id, await copy(agentPrompt(scan, a.id)))} className={btn}>
              <AgentIcon agent={a.id} />
              {done === a.id ? state(a.id, "") : `Copy for ${a.name}`}
            </button>
          ))}
        </div>
        <p className="mt-3 text-[12px] text-mute">Copies a ready-to-paste prompt with the full report. Open the agent in the DApp&apos;s repository and paste it.</p>
      </div>
    </section>
  );
}

function DownloadIcon() {
  return (
    <svg width="14" height="14" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.5" aria-hidden="true">
      <path d="M8 2v8M4.5 6.5 8 10l3.5-3.5M2.5 13.5h11" />
    </svg>
  );
}

function CopyIcon() {
  return (
    <svg width="14" height="14" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.5" aria-hidden="true">
      <rect x="5" y="5" width="8.5" height="8.5" />
      <path d="M11 5V2.5H2.5V11H5" />
    </svg>
  );
}
