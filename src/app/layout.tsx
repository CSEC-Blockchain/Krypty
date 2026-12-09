import type { Metadata } from "next";
import { GeistSans } from "geist/font/sans";
import { GeistMono } from "geist/font/mono";
import Link from "next/link";
import "./globals.css";

export const metadata: Metadata = {
  title: "Krypty — Find the cracks before attackers do",
  description: "Automated application-layer security testing for Web3 DApps.",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" className={`${GeistSans.variable} ${GeistMono.variable}`}>
      <body className="min-h-screen font-sans">
        <header className="sticky top-0 z-20 border-b border-line bg-ink/85 backdrop-blur">
          <div className="mx-auto flex h-14 max-w-[1200px] items-center justify-between px-5 sm:px-8">
            <Link href="/" className="group flex items-center gap-3">
              <span className="grid h-6 w-6 place-items-center bg-lime font-mono text-[13px] font-bold text-black">K</span>
              <span className="text-[15px] font-semibold tracking-tight">Krypty</span>
              <span className="hidden text-[13px] text-mute sm:inline">/ DApp security testing</span>
            </Link>
            <nav className="flex items-center gap-6 text-[13px] text-dim">
              <Link href="/" className="hover:text-fg">Dashboard</Link>
              <a href="#checks" className="hidden hover:text-fg sm:inline">Checks</a>
              <span className="hidden items-center gap-2 font-mono text-[11px] uppercase tracking-wider text-mute md:flex">
                <span className="h-1.5 w-1.5 bg-lime" /> passive mode
              </span>
            </nav>
          </div>
        </header>
        <main className="mx-auto max-w-[1200px] px-5 pb-24 sm:px-8">{children}</main>
        <footer className="border-t border-line">
          <div className="mx-auto flex max-w-[1200px] flex-col gap-2 px-5 py-6 text-[12px] text-mute sm:flex-row sm:justify-between sm:px-8">
            <span>Krypty — find the cracks before attackers do.</span>
            <span>Only scan targets you are authorized to test. Scans are passive and history is kept in memory only.</span>
          </div>
        </footer>
      </body>
    </html>
  );
}
