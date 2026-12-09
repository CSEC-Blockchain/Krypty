import { NextResponse } from "next/server";
import { fixtureOrigins } from "@/lib/scanner/safety/fixture-allowlist";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

/** Exposes which local demo fixtures (if any) are enabled, so the UI can offer them. */
export async function GET() {
  return NextResponse.json({ fixtures: [...fixtureOrigins()].map((o) => `${o}/`) });
}
