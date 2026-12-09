import { NextResponse, type NextRequest } from "next/server";
import { scanRequestSchema, normalizeTargetInput, UnsafeTargetError } from "@/lib/scanner/safety/url-validate";
import { startScan, listScans, ScanRejectedError } from "@/lib/scanner/orchestrator";
import { rateLimit } from "@/lib/rate-limit";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function GET() {
  return NextResponse.json({ scans: listScans() });
}

export async function POST(req: NextRequest) {
  const ip = req.headers.get("x-forwarded-for")?.split(",")[0]?.trim() || "local";
  if (!rateLimit(`scan:${ip}`, 10, 60_000)) {
    return NextResponse.json({ error: "Rate limit exceeded: max 10 scans per minute." }, { status: 429 });
  }
  const text = await req.text();
  if (text.length > 4096) return NextResponse.json({ error: "Request body too large" }, { status: 413 });
  let json: unknown;
  try {
    json = JSON.parse(text);
  } catch {
    return NextResponse.json({ error: "Invalid JSON body" }, { status: 400 });
  }
  const parsed = scanRequestSchema.safeParse(json);
  if (!parsed.success) {
    return NextResponse.json({ error: parsed.error.issues[0]?.message ?? "Invalid request" }, { status: 400 });
  }
  try {
    const scan = startScan(normalizeTargetInput(parsed.data.url));
    return NextResponse.json({ id: scan.id, target: scan.target }, { status: 202 });
  } catch (e) {
    if (e instanceof UnsafeTargetError) return NextResponse.json({ error: `Blocked by safety policy: ${e.message}` }, { status: 400 });
    if (e instanceof ScanRejectedError) return NextResponse.json({ error: e.message }, { status: 429 });
    return NextResponse.json({ error: "Could not start scan" }, { status: 500 });
  }
}
