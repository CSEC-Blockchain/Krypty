import type { Metadata } from "next";
import { GeistSans } from "geist/font/sans";
import { GeistMono } from "geist/font/mono";
import Link from "next/link";
import { CsecSymbol, KryptyLogo, OWNER } from "@/components/brand";
import { THEME_INIT_SCRIPT, ThemeToggle } from "@/components/ThemeToggle";
import "./globals.css";

export const metadata: Metadata = {
  title: "Krypty — Find the cracks before attackers do",
  description: "Automated application-layer security testing for Web3 DApps. A CSEC ASTU Blockchain product.",
  applicationName: "Krypty",
  authors: [{ name: OWNER.longName }],
  creator: OWNER.longName,
  publisher: OWNER.longName,
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" className={`${GeistSans.variable} ${GeistMono.variable}`} suppressHydrationWarning>
      <head>
        <script dangerouslySetInnerHTML={{ __html: THEME_INIT_SCRIPT }} />
      </head>
      <body className="min-h-screen font-sans">
        <header className="sticky top-0 z-20 border-b border-line bg-ink/85 backdrop-blur">
          <div className="mx-auto flex h-14 max-w-[1200px] items-center justify-between px-5 sm:px-8">
            <Link href="/" className="group flex items-center gap-3">
              <KryptyLogo />
            </Link>
            <nav className="flex items-center gap-6 text-[13px] text-dim">
              <Link href="/" className="hover:text-fg">Dashboard</Link>
              <a href="#checks" className="hidden hover:text-fg sm:inline">Checks</a>
              <span className="hidden items-center gap-2 font-mono text-[11px] uppercase tracking-wider text-mute md:flex">
                <span className="h-1.5 w-1.5 bg-lime" /> passive mode
              </span>
              <span className="hidden h-5 w-px bg-line-strong lg:block" />
              <span className="hidden items-center gap-2 font-mono text-[11px] uppercase tracking-wider text-mute lg:flex" title={OWNER.longName}>
                by <CsecSymbol size={24} /> CSEC ASTU
              </span>
              <ThemeToggle />
            </nav>
          </div>
        </header>
        <main className="mx-auto max-w-[1200px] px-5 pb-24 sm:px-8">{children}</main>
        <footer className="border-t border-line">
          <div className="mx-auto grid max-w-[1200px] gap-8 px-5 py-10 sm:grid-cols-[1fr_auto] sm:items-end sm:px-8">
            <div className="flex items-start gap-4">
              <CsecSymbol size={40} className="shrink-0" />
              <div>
                <div className="font-mono text-[11px] uppercase tracking-[0.14em] text-mute">Built and owned by</div>
                <div className="mt-1 text-[15px] font-medium tracking-tight">{OWNER.longName}</div>
                <div className="mt-1 text-[12.5px] text-mute">
                  {OWNER.university} · {OWNER.place}
                </div>
              </div>
            </div>
            <div className="flex flex-col gap-1.5 text-[12px] text-mute sm:items-end sm:text-right">
              <span className="flex items-center gap-2 text-dim">
                <KryptyLogo className="scale-90" /> <span className="text-mute">— find the cracks before attackers do.</span>
              </span>
              <span>Only scan targets you are authorized to test. Scans are passive; history stays in your browser.</span>
              <span className="font-mono text-[11px]">© {new Date().getFullYear()} {OWNER.name}. Krypty is a product of {OWNER.name}.</span>
            </div>
          </div>
        </footer>
      </body>
    </html>
  );
}
