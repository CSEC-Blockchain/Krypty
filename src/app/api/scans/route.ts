import { NextResponse, type NextRequest } from "next/server";
import { scanRequestSchema, normalizeTargetInput, UnsafeTargetError } from "@/lib/scanner/safety/url-validate";
import { createScan, executeScan, listScans, ScanRejectedError } from "@/lib/scanner/orchestrator";
import { rateLimit } from "@/lib/rate-limit";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";
/** The scan runs inside this request (serverless-safe); the scanner's own budget is 60s. */
export const maxDuration = 90;

export async function GET() {
  return NextResponse.json({ scans: listScans() });
}

/**
 * Starts a scan and streams its progress as NDJSON: one `{"type":"snapshot","scan":…}` line per
 * update, ending with the final snapshot. The scan runs within this request, so it works on
 * serverless platforms where background work and in-memory state do not survive the response.
 */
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
  let created: ReturnType<typeof createScan>;
  try {
    created = createScan(normalizeTargetInput(parsed.data.url));
  } catch (e) {
    if (e instanceof UnsafeTargetError) return NextResponse.json({ error: `Blocked by safety policy: ${e.message}` }, { status: 400 });
    if (e instanceof ScanRejectedError) return NextResponse.json({ error: e.message }, { status: 429 });
    return NextResponse.json({ error: "Could not start scan" }, { status: 500 });
  }

  const { scan, url } = created;
  const encoder = new TextEncoder();
  const stream = new ReadableStream<Uint8Array>({
    async start(controller) {
      let last = "";
      const emit = () => {
        const line = JSON.stringify({ type: "snapshot", scan });
        if (line === last) return;
        last = line;
        controller.enqueue(encoder.encode(`${line}\n`));
      };
      emit();
      const tick = setInterval(emit, 350);
      try {
        await executeScan(scan, url);
      } finally {
        clearInterval(tick);
        emit();
        controller.close();
      }
    },
  });
  return new Response(stream, {
    status: 200,
    headers: {
      "content-type": "application/x-ndjson; charset=utf-8",
      "cache-control": "no-store, no-transform",
      "x-accel-buffering": "no",
      "x-scan-id": scan.id,
    },
  });
}
