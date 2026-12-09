import type { Metadata } from "next";
import { ScanForm } from "@/components/ScanForm";
import { RecentScans } from "@/components/RecentScans";

export const metadata: Metadata = { title: "Dashboard — Krypty" };

export default function Dashboard() {
  return (
    <div>
      <section className="pt-12 pb-10 sm:pt-16">
        <h1 className="text-[32px] font-semibold leading-tight tracking-[-0.03em] sm:text-[40px]">Dashboard</h1>
        <p className="mt-3 max-w-[60ch] text-[15px] leading-relaxed text-dim">
          Enter a DApp URL to start a passive scan. Reports are kept in this browser.
        </p>
        <div className="mt-8 max-w-[860px]">
          <ScanForm />
        </div>
      </section>
      <section className="pb-12">
        <RecentScans />
      </section>
    </div>
  );
}
