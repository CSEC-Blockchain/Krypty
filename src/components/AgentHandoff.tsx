import { AGENTS } from "@/lib/report/markdown";
import { AgentIcon } from "./AgentIcons";

/**
 * Hero illustration: a Krypty report is written, then handed off to each coding agent in turn.
 * Pure CSS animation (see .kr-* in globals.css); it shows the finished state when the user
 * prefers reduced motion. The report content is an illustrative example, not a real scan.
 */
const LINES: { text: string; tone?: "key" | "high" | "med" | "head" | "mute" }[] = [
  { text: "---", tone: "mute" },
  { text: "tool: Krypty", tone: "key" },
  { text: "risk_score: 72", tone: "key" },
  { text: "---", tone: "mute" },
  { text: "## Findings", tone: "head" },
  { text: "[High] Unlimited token approval", tone: "high" },
  { text: "[Medium] Missing CSP", tone: "med" },
  { text: "## Instructions for AI agents", tone: "head" },
];

const TONE: Record<string, string> = {
  key: "text-dim",
  high: "text-sev-high",
  med: "text-sev-medium",
  head: "text-fg",
  mute: "text-mute",
};

// Tile centres in the 64 x 232 connector area (tiles are 64px tall with 20px gaps).
const Y = [32, 116, 200];

export function AgentHandoff() {
  return (
    <figure aria-label="A Krypty report handed off to Claude Code, Cursor and Antigravity" className="kr-handoff relative">
      <div className="mb-4 flex items-center justify-between">
        <span className="font-mono text-[11px] uppercase tracking-[0.12em] text-mute">Agent-ready reports</span>
        <span className="font-mono text-[11px] text-mute">.md → agent</span>
      </div>
      <div className="flex items-center">
        {/* Report document */}
        <div className="h-[232px] min-w-0 flex-1 border border-line-strong bg-panel">
          <div className="flex items-center justify-between border-b border-line px-3 py-2">
            <span className="flex gap-1.5">
              <span className="h-2 w-2 bg-line-strong" />
              <span className="h-2 w-2 bg-line-strong" />
              <span className="h-2 w-2 bg-lime" />
            </span>
            <span className="truncate font-mono text-[10.5px] text-mute">example-report.md</span>
          </div>
          <div className="space-y-[7px] px-3 py-3 font-mono text-[11px] leading-none">
            {LINES.map((l, i) => (
              <div key={i} className={`kr-line truncate ${TONE[l.tone ?? "key"]}`} style={{ animationDelay: `${i * 0.12}s` }}>
                {l.text}
              </div>
            ))}
            <div className="kr-line flex items-center gap-1.5 pt-1 text-lime" style={{ animationDelay: `${LINES.length * 0.12}s` }}>
              <span className="kr-caret inline-block h-3 w-[6px] bg-lime" />
            </div>
          </div>
        </div>

        {/* Connectors with travelling packets */}
        <svg width="64" height="232" viewBox="0 0 64 232" aria-hidden="true" className="shrink-0 overflow-visible">
          {Y.map((y, i) => {
            const d = `M0 116 C32 116 32 ${y} 64 ${y}`;
            return (
              <g key={i}>
                <path d={d} fill="none" stroke="var(--color-line-strong)" strokeWidth="1" />
                <path d={d} pathLength={100} fill="none" stroke="var(--color-lime)" strokeWidth="2" strokeLinecap="square" className={`kr-packet kr-packet-${i + 1}`} />
              </g>
            );
          })}
          <rect x="-3" y="113" width="6" height="6" fill="var(--color-lime)" />
        </svg>

        {/* Agents */}
        <ul className="flex w-[172px] shrink-0 flex-col gap-5">
          {AGENTS.map((a, i) => (
            <li key={a.id} className="relative flex h-16 items-center gap-3 border border-line-strong bg-panel px-3.5">
              <span className={`kr-glow kr-tile-${i + 1} pointer-events-none absolute -inset-px border border-lime`} />
              <span className={`kr-icon kr-tile-${i + 1}-icon`}>
                <AgentIcon agent={a.id} size={22} />
              </span>
              <span className="min-w-0">
                <span className="block truncate text-[13px] text-fg">{a.name}</span>
                <span className="relative block h-4 font-mono text-[10.5px]">
                  <span className={`kr-wait kr-tile-${i + 1}-wait absolute inset-0 whitespace-nowrap text-mute`}>waiting…</span>
                  <span className={`kr-done kr-tile-${i + 1}-done absolute inset-0 whitespace-nowrap text-lime`}>✓ received</span>
                </span>
              </span>
            </li>
          ))}
        </ul>
      </div>
    </figure>
  );
}
