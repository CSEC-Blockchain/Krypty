/**
 * CLI demo: scans the local fixtures (or a URL given as argv) and prints a findings summary.
 *   KRYPTY_FIXTURE_ORIGINS=http://127.0.0.1:8101,https://127.0.0.1:8102 npx tsx scripts/demo-scan.ts [url...]
 */
import { startScan, getScan } from "../src/lib/scanner/orchestrator";

async function scan(url: string) {
  const s = startScan(url);
  while (["queued", "running"].includes(getScan(s.id)!.status)) await new Promise((r) => setTimeout(r, 200));
  const r = getScan(s.id)!;
  console.log(`\n=== ${url} → ${r.status}${r.error ? ` (${r.error})` : ""}`);
  console.log(`risk: ${r.risk?.score} ${r.risk?.rating}`, r.risk?.counts);
  for (const st of r.stages) console.log(`  [${st.status}] ${st.label} — ${st.detail ?? ""}`);
  for (const f of r.findings) console.log(`  ${f.severity.padEnd(13)} ${f.confidence.padEnd(6)} ${f.classification.padEnd(11)} ${f.ruleId}: ${f.title}\n      ${f.evidence[0]?.value.slice(0, 140)}`);
  for (const l of r.metadata?.limitations ?? []) console.log(`  limitation: ${l}`);
  return r;
}

const targets = process.argv.slice(2).length ? process.argv.slice(2) : ["http://127.0.0.1:8101/", "https://127.0.0.1:8102/"];
(async () => {
  for (const t of targets) await scan(t);
  process.exit(0);
})();
