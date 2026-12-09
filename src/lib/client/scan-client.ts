"use client";

import { useEffect, useState, useSyncExternalStore } from "react";
import type { Scan, ScanSummary } from "@/lib/scanner/types";

/**
 * Client-side scan store. Scans stream from POST /api/scans (NDJSON); finished scans are kept
 * in localStorage so reports survive serverless deployments where server memory is per-instance.
 * Only redacted findings are ever stored (secrets are redacted server-side at detection time).
 */

const KEY = "krypty:scans:v1";
const MAX_STORED = 25;
const live = new Map<string, Scan>();
const listeners = new Set<() => void>();
let version = 0;

function notify() {
  version++;
  for (const l of listeners) l();
}

function subscribe(l: () => void) {
  listeners.add(l);
  return () => listeners.delete(l);
}

function readStored(): Scan[] {
  if (typeof window === "undefined") return [];
  try {
    const raw = window.localStorage.getItem(KEY);
    return raw ? (JSON.parse(raw) as Scan[]) : [];
  } catch {
    return [];
  }
}

function persist(scan: Scan) {
  try {
    const all = [scan, ...readStored().filter((s) => s.id !== scan.id)].slice(0, MAX_STORED);
    window.localStorage.setItem(KEY, JSON.stringify(all));
  } catch {
    /* storage full or disabled — live view still works */
  }
}

/** How long a finished report is held back before it is shown (5–10 s). */
export const REPORT_HOLD_MS = { min: 5_000, max: 10_000 } as const;

/**
 * Holds a completed scan for 5–10 s before revealing it. Meanwhile the final stage shows as running,
 * so the user sees the report being compiled rather than an instant result. The real scan is kept
 * unchanged and persisted only when it is revealed.
 */
function holdReport(scan: Scan) {
  const holdMs = REPORT_HOLD_MS.min + Math.random() * (REPORT_HOLD_MS.max - REPORT_HOLD_MS.min);
  const pending: Scan = {
    ...scan,
    status: "running",
    finishedAt: undefined,
    stages: scan.stages.map((st) => (st.id === "report" ? { ...st, status: "running", endedAt: undefined, detail: "Compiling report" } : st)),
  };
  live.set(scan.id, pending);
  notify();
  setTimeout(() => {
    live.set(scan.id, scan);
    persist(scan);
    notify();
  }, holdMs);
}

/** Starts a scan; resolves with the scan id once the first snapshot arrives. */
export async function startScan(url: string): Promise<string> {
  const res = await fetch("/api/scans", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ url, authorized: true }),
  });
  if (!res.ok || !res.body) {
    const data = (await res.json().catch(() => ({}))) as { error?: string };
    throw new Error(data.error ?? `Request failed (${res.status})`);
  }
  const reader = res.body.getReader();
  const decoder = new TextDecoder();
  let buffer = "";
  let resolveId!: (id: string) => void;
  let rejectId!: (e: Error) => void;
  const idPromise = new Promise<string>((res2, rej) => {
    resolveId = res2;
    rejectId = rej;
  });
  let current: Scan | null = null;

  const apply = (scan: Scan) => {
    current = scan;
    resolveId(scan.id);
    if (scan.status === "completed") return holdReport(scan);
    live.set(scan.id, scan);
    if (scan.status === "failed") persist(scan);
    notify();
  };

  void (async () => {
    try {
      for (;;) {
        const { value, done } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        let nl: number;
        while ((nl = buffer.indexOf("\n")) !== -1) {
          const line = buffer.slice(0, nl).trim();
          buffer = buffer.slice(nl + 1);
          if (!line) continue;
          const msg = JSON.parse(line) as { type: string; scan?: Scan };
          if (msg.type === "snapshot" && msg.scan) apply(msg.scan);
        }
      }
      const finished = current as Scan | null;
      if (!finished) rejectId(new Error("Scan stream ended unexpectedly"));
      else if (finished.status !== "completed" && finished.status !== "failed") {
        apply({ ...finished, status: "failed", error: "Connection to the scanner was lost before the scan finished.", finishedAt: Date.now() });
      }
    } catch (e) {
      const prev = current as Scan | null;
      if (prev) apply({ ...prev, status: "failed", error: `Connection lost: ${(e as Error).message}`, finishedAt: Date.now() });
      else rejectId(e as Error);
    }
  })();
  return idPromise;
}

/** Live → localStorage → server (long-lived servers) lookup, with polling for server-side running scans. */
export function useScan(id: string) {
  useSyncExternalStore(subscribe, () => version, () => 0);
  const [server, setServer] = useState<Scan | null>(null);
  const [error, setError] = useState<string | null>(null);
  const local = live.get(id) ?? (typeof window !== "undefined" ? readStored().find((s) => s.id === id) : undefined);

  useEffect(() => {
    if (local) return;
    let alive = true;
    let timer: ReturnType<typeof setTimeout>;
    const load = async () => {
      try {
        const res = await fetch(`/api/scans/${id}`, { cache: "no-store" });
        const data = (await res.json()) as { scan?: Scan; error?: string };
        if (!alive) return;
        if (!res.ok || !data.scan) return setError(data.error ?? `Request failed (${res.status})`);
        setServer(data.scan);
        if (data.scan.status === "queued" || data.scan.status === "running") timer = setTimeout(load, 700);
      } catch {
        if (alive) timer = setTimeout(load, 1500);
      }
    };
    void load();
    return () => {
      alive = false;
      clearTimeout(timer);
    };
  }, [id, local]);

  return { scan: local ?? server, error: local ? null : error };
}

function summarize(s: Scan): ScanSummary {
  return { id: s.id, target: s.target, status: s.status, createdAt: s.createdAt, finishedAt: s.finishedAt, error: s.error, risk: s.risk, findingCount: s.findings.length };
}

/** Recent scans: this browser's history merged with the server's in-memory list (if any). */
export function useRecentScans(): ScanSummary[] | null {
  useSyncExternalStore(subscribe, () => version, () => 0);
  const [server, setServer] = useState<ScanSummary[] | null>(null);
  const hydrated = useSyncExternalStore(subscribe, () => true, () => false);
  useEffect(() => {
    let alive = true;
    const load = () =>
      fetch("/api/scans", { cache: "no-store" })
        .then((r) => r.json())
        .then((d: { scans: ScanSummary[] }) => alive && setServer(d.scans))
        .catch(() => alive && setServer([]));
    void load();
    const t = setInterval(load, 4000);
    return () => {
      alive = false;
      clearInterval(t);
    };
  }, []);
  if (!hydrated) return null;
  const merged = new Map<string, ScanSummary>();
  for (const s of server ?? []) merged.set(s.id, s);
  for (const s of readStored()) merged.set(s.id, summarize(s));
  for (const s of live.values()) merged.set(s.id, summarize(s));
  return [...merged.values()].sort((a, b) => b.createdAt - a.createdAt);
}
