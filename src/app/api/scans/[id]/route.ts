import { NextResponse } from "next/server";
import { getScan } from "@/lib/scanner/orchestrator";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function GET(_req: Request, { params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  if (!/^[0-9a-f-]{36}$/.test(id)) return NextResponse.json({ error: "Invalid scan id" }, { status: 400 });
  const scan = getScan(id);
  if (!scan) return NextResponse.json({ error: "Scan not found (history is in-memory and resets on restart)" }, { status: 404 });
  return NextResponse.json({ scan }, { headers: { "cache-control": "no-store" } });
}
