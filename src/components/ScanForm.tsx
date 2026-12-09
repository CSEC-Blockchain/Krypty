"use client";

import { useEffect, useState } from "react";
import { useRouter } from "next/navigation";

export function ScanForm() {
  const router = useRouter();
  const [url, setUrl] = useState("");
  const [authorized, setAuthorized] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [fixtures, setFixtures] = useState<string[]>([]);

  useEffect(() => {
    fetch("/api/config")
      .then((r) => r.json())
      .then((d: { fixtures: string[] }) => setFixtures(d.fixtures))
      .catch(() => {});
  }, []);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    if (!url.trim()) return setError("Enter a DApp URL to scan.");
    if (!authorized) return setError("Confirm you are authorized to test this target.");
    setBusy(true);
    try {
      const res = await fetch("/api/scans", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ url, authorized: true }),
      });
      const data = (await res.json()) as { id?: string; error?: string };
      if (!res.ok || !data.id) throw new Error(data.error ?? `Request failed (${res.status})`);
      router.push(`/scan/${data.id}`);
    } catch (err) {
      setError((err as Error).message);
      setBusy(false);
    }
  }

  return (
    <form onSubmit={submit} className="w-full" noValidate>
      <div className="flex flex-col border border-line-strong bg-panel focus-within:border-lime/60 sm:flex-row">
        <label htmlFor="target" className="flex items-center border-b border-line px-4 font-mono text-[12px] uppercase tracking-wider text-mute sm:border-b-0 sm:border-r">
          Target
        </label>
        <input
          id="target"
          type="text"
          inputMode="url"
          autoComplete="off"
          spellCheck={false}
          placeholder="https://app.your-dapp.xyz"
          value={url}
          onChange={(e) => setUrl(e.target.value)}
          className="h-14 min-w-0 flex-1 bg-transparent px-4 font-mono text-[15px] text-fg outline-none placeholder:text-mute"
        />
        <button
          type="submit"
          disabled={busy}
          className="h-14 bg-lime px-7 text-[14px] font-semibold text-black transition hover:bg-[#d4ff66] disabled:cursor-wait disabled:opacity-70"
        >
          {busy ? "Starting…" : "Start scan →"}
        </button>
      </div>
      <div className="mt-3 flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <label className="flex cursor-pointer items-center gap-2.5 text-[13px] text-dim select-none">
          <input type="checkbox" checked={authorized} onChange={(e) => setAuthorized(e.target.checked)} className="h-4 w-4 accent-[#c6ff3d]" />
          I own this target or am explicitly authorized to test it.
        </label>
        {fixtures.length > 0 && (
          <div className="flex flex-wrap items-center gap-2 text-[12px] text-mute">
            <span className="font-mono uppercase tracking-wider">Local fixtures:</span>
            {fixtures.map((f, i) => (
              <button
                type="button"
                key={f}
                onClick={() => {
                  setUrl(f);
                  setAuthorized(true);
                }}
                className="border border-line-strong px-2 py-0.5 font-mono text-dim hover:border-lime/60 hover:text-fg"
              >
                {i === 0 ? "vulnerable" : i === 1 ? "clean" : f}
              </button>
            ))}
          </div>
        )}
      </div>
      {error && (
        <p role="alert" className="mt-3 border-l-2 border-sev-critical bg-sev-critical/5 px-3 py-2 text-[13px] text-sev-critical">
          {error}
        </p>
      )}
    </form>
  );
}
