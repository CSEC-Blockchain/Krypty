import Link from "next/link";
import { AgentHandoff } from "@/components/AgentHandoff";
import { accent, display } from "./fonts";
import { Label } from "@/components/ui";
import { CsecSymbol, KryptyMark, OWNER } from "@/components/brand";

const CHECKS = [
  ["01", "Exposed secrets", "High-confidence credential patterns in served HTML and JavaScript — private keys, cloud and API keys. Always redacted."],
  ["02", "Security headers", "CSP, HSTS, nosniff, Referrer-Policy and frame protection. Missing hardening is reported as such, not as an exploit."],
  ["03", "HTTPS & mixed content", "Plain-HTTP delivery, downgrade redirects, insecure scripts, media and form actions — with the exact URLs."],
  ["04", "Unsafe redirects", "Observed redirect chains, redirect parameters carrying external URLs and DOM sinks fed by the URL. No payloads sent."],
  ["05", "Wallet requests", "Every request the page sends the wallet, decoded: approvals, permits, blind hashes, SIWE. Krypty answers with a synthetic account and signs nothing."],
  ["06", "Authentication", "SIWE message structure, client-side nonces, tokens in Web Storage and session cookie flags — frontend signals only."],
  ["07", "Contract checks", "Read-only lookups on the contracts the DApp uses: code at the address, verified source, upgrade keys and owners."],
  ["08", "Agent-ready reports", "Export any report as Markdown, or copy it as a prompt for Claude Code, Cursor or Antigravity to start fixing."],
] as const;

export default function Home() {
  return (
    <div className="grid-bg -mx-5 px-5 sm:-mx-8 sm:px-8">
      <section
        className={`${display.variable} ${accent.variable} grid items-center gap-14 pt-20 pb-20 sm:pt-28 sm:pb-24 lg:min-h-[calc(100svh-3.5rem)] lg:grid-cols-[minmax(0,1.2fr)_minmax(0,1fr)] lg:py-16`}
      >
        <div>
          <h1 className="hero-display max-w-[13ch] text-[52px] font-semibold leading-[0.95] tracking-[-0.045em] sm:text-[80px] xl:text-[96px]">
            Find the cracks <span className="hero-accent text-lime">before</span> attackers do.
          </h1>
          <p className="mt-8 max-w-[52ch] text-[17px] leading-relaxed text-dim sm:text-[19px]">
            Krypty renders your DApp in an isolated browser, inspects its HTTP surface and served code, and returns an evidence-backed
            report — every finding with its source, confidence and a fix.
          </p>
          <div className="mt-12 flex flex-wrap items-center gap-3">
            <Link href="/dashboard" className="inline-flex h-14 items-center bg-lime px-8 text-[15px] font-semibold text-on-lime transition hover:bg-lime-dim">
              Start scanning →
            </Link>
            <a href="#checks" className="inline-flex h-14 items-center border border-line-strong px-7 text-[15px] text-dim transition hover:border-fg hover:text-fg">
              What Krypty checks
            </a>
          </div>
        </div>
        <div className="hidden sm:block">
          <AgentHandoff />
        </div>
      </section>

      <section id="checks" className="scroll-mt-20 pb-8">
        <div className="mb-5 flex items-end justify-between">
          <Label>Seven passive checks · one export</Label>
          <span className="hidden font-mono text-[11px] text-mute sm:block">no transactions · no signatures · no exploit payloads</span>
        </div>
        <div className="grid gap-px border border-line bg-line sm:grid-cols-2 lg:grid-cols-4">
          {CHECKS.map(([n, title, body]) => (
            <div key={n} className="bg-ink p-6">
              <div className="font-mono text-[12px] text-lime">{n}</div>
              <h3 className="mt-4 text-[17px] font-medium tracking-tight">{title}</h3>
              <p className="mt-2 text-[13.5px] leading-relaxed text-dim">{body}</p>
            </div>
          ))}
        </div>
      </section>

      <section id="about" className="scroll-mt-20 pt-8 pb-8">
        <Label>Ownership</Label>
        <div className="mt-5 grid gap-px border border-line bg-line md:grid-cols-[auto_1fr]">
          <div className="flex items-center gap-5 bg-ink p-6 sm:p-8">
            <KryptyMark size={40} className="text-fg" />
            <span className="h-10 w-px bg-line-strong" />
            <CsecSymbol size={44} />
          </div>
          <div className="bg-ink p-6 sm:p-8">
            <h2 className="text-[20px] font-medium tracking-tight">
              Krypty is built and owned by the {OWNER.longName}.
            </h2>
            <p className="mt-2 max-w-[70ch] text-[13.5px] leading-relaxed text-dim">
              Blockchain developers, Web3 engineers and security researchers. The team designs, maintains and is
              responsible for Krypty, its safety model and its findings methodology.
            </p>
          </div>
        </div>
      </section>
    </div>
  );
}
