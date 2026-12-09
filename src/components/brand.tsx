/**
 * Krypty mark — "the found crack".
 * A solid block (24 × 24 u) split by one stepped, orthogonal fissure 2 u wide.
 * Drawn on the same square-block logic as the CSEC ASTU Blockchain "Block C",
 * so the product mark and its owner's mark read as one family.
 */
export function KryptyMark({ size = 24, className = "" }: { size?: number; className?: string }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      className={className}
      role="img"
      aria-label="Krypty"
      shapeRendering="crispEdges"
    >
      <path fill="currentColor" d="M0 0H13V9H10V24H0Z" />
      <path fill="currentColor" d="M15 0H24V24H12V11H15Z" />
    </svg>
  );
}

export function KryptyLogo({ className = "" }: { className?: string }) {
  return (
    <span className={`flex items-center gap-2.5 ${className}`}>
      <KryptyMark size={22} className="text-lime" />
      <span className="text-[16px] font-semibold tracking-[-0.03em]">krypty</span>
    </span>
  );
}

/**
 * CSEC ASTU Blockchain symbol ("Block C"), dark-ground artwork exactly as the
 * team's identity system specifies: paper C (eroded 0.5 u), Genesis Orange block.
 * Do not recolour, rotate or move the block.
 */
export function CsecSymbol({ size = 24, className = "" }: { size?: number; className?: string }) {
  return (
    <svg width={size} height={size} viewBox="0 0 256 256" className={className} role="img" aria-label="CSEC ASTU Blockchain">
      <path fill="#F7F7F5" d="M44.5 40.5L219.5 40.5L219.5 87.5L99.5 87.5L99.5 168.5L219.5 168.5L219.5 215.5L44.5 215.5Z" />
      <path fill="#F7931A" d="M148.5 104.5H195.5V151.5H148.5Z" />
    </svg>
  );
}

export const OWNER = {
  name: "CSEC ASTU Blockchain",
  longName: "CSEC ASTU Blockchain Team",
  university: "Adama Science and Technology University",
  place: "Adama, Ethiopia",
} as const;
