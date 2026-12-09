import type { AgentId } from "@/lib/report/markdown";

/*
 * Agent marks, used only to label the "copy for <agent>" buttons.
 * Claude Code: Simple Icons (CC0-1.0). Cursor and Antigravity: LobeHub icons (MIT).
 * The marks belong to their owners; they identify the tool and imply no endorsement of Krypty.
 */
const PATHS: Record<AgentId, { d: string; evenOdd?: boolean }> = {
  "claude-code": { d: "M21 10.5h3v3h-3v3h-1.5v3H18v-3h-1.5v3H15v-3H9v3H7.5v-3H6v3H4.5v-3H3v-3H0v-3h3v-6h18Zm-15 0h1.5v-3H6Zm10.5 0H18v-3h-1.5z" },
  cursor: {
    d: "M22.106 5.68L12.5.135a.998.998 0 00-.998 0L1.893 5.68a.84.84 0 00-.419.726v11.186c0 .3.16.577.42.727l9.607 5.547a.999.999 0 00.998 0l9.608-5.547a.84.84 0 00.42-.727V6.407a.84.84 0 00-.42-.726zm-.603 1.176L12.228 22.92c-.063.108-.228.064-.228-.061V12.34a.59.59 0 00-.295-.51l-9.11-5.26c-.107-.062-.063-.228.062-.228h18.55c.264 0 .428.286.296.514z",
    evenOdd: true,
  },
  antigravity: {
    d: "M21.751 22.607c1.34 1.005 3.35.335 1.508-1.508C17.73 15.74 18.904 1 12.037 1 5.17 1 6.342 15.74.815 21.1c-2.01 2.009.167 2.511 1.507 1.506 5.192-3.517 4.857-9.714 9.715-9.714 4.857 0 4.522 6.197 9.714 9.715z",
  },
};

const COLORS: Record<AgentId, string> = { "claude-code": "#D97757", cursor: "currentColor", antigravity: "#3186FF" };

export function AgentIcon({ agent, size = 16 }: { agent: AgentId; size?: number }) {
  const p = PATHS[agent];
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" aria-hidden="true" fill={COLORS[agent]} className="shrink-0">
      <path d={p.d} fillRule={p.evenOdd ? "evenodd" : undefined} />
    </svg>
  );
}
