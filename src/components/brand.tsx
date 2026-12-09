/**
 * Krypty mark — "the cracked K".
 * A K on a 24 × 24 u grid: a 7 u stem and an 8 u chevron whose tip stops
 * 2.5 u short of the stem. The gap at the joint is the crack Krypty finds.
 * Stem takes the text colour, chevron the accent, so it adapts to light and dark.
 */
export function KryptyMark({ size = 24, className = "", mono = false }: { size?: number; className?: string; mono?: boolean }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" className={className} role="img" aria-label="Krypty">
      <rect x="0" y="0" width="7" height="24" fill="currentColor" />
      <path d="M16 0H24L17.5 12L24 24H16L9.5 12Z" fill={mono ? "currentColor" : "var(--color-lime)"} />
    </svg>
  );
}

export function KryptyLogo({ className = "" }: { className?: string }) {
  return (
    <span className={`flex items-center gap-2.5 ${className}`}>
      <KryptyMark size={20} className="text-fg" />
      <span className="text-[17px] font-semibold tracking-[-0.035em]">krypty</span>
    </span>
  );
}

/**
 * CSEC ASTU Blockchain symbol ("Block C"), as the team's identity system specifies:
 * on dark grounds a paper C (eroded 0.5 u), on light grounds an ink C; the block is
 * always Genesis Orange. Do not recolour, rotate or move the block.
 */
export function CsecSymbol({ size = 24, className = "" }: { size?: number; className?: string }) {
  return (
    <svg width={size} height={size} viewBox="0 0 256 256" className={className} role="img" aria-label="CSEC ASTU Blockchain">
      <g className="csec-on-dark">
        <path fill="#F7F7F5" d="M44.5 40.5L219.5 40.5L219.5 87.5L99.5 87.5L99.5 168.5L219.5 168.5L219.5 215.5L44.5 215.5Z" />
        <path fill="#F7931A" d="M148.5 104.5H195.5V151.5H148.5Z" />
      </g>
      <g className="csec-on-light">
        <path fill="#0B0B0C" d="M44 40L220 40L220 88L100 88L100 168L220 168L220 216L44 216Z" />
        <path fill="#F7931A" d="M148 104H196V152H148Z" />
      </g>
    </svg>
  );
}

export const OWNER = {
  name: "CSEC ASTU Blockchain",
  longName: "CSEC ASTU Blockchain Team",
  university: "Adama Science and Technology University",
  place: "Adama, Ethiopia",
} as const;
