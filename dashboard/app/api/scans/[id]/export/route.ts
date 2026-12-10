import { NextRequest, NextResponse } from "next/server";
import { getScan } from "@/lib/store";
import { renderHtmlReport } from "@wifisentinel/reporter/html.reporter.js";

export async function GET(
  _request: NextRequest,
  { params }: { params: Promise<{ id: string }> },
) {
  try {
    const { id } = await params;
    const stored = getScan(id);
    const html = renderHtmlReport(stored);
    // The timestamp comes from the stored record (possibly an imported file),
    // so keep only filename-safe characters before it reaches a header.
    const date = stored.scan.meta.timestamp.split("T")[0].replace(/[^0-9A-Za-z-]/g, "").slice(0, 32) || "scan";

    return new NextResponse(html, {
      headers: {
        "Content-Type": "text/html",
        "Content-Disposition": `attachment; filename="wifisentinel-report-${date}.html"`,
        "X-Content-Type-Options": "nosniff",
        "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'",
        "Cache-Control": "no-store",
      },
    });
  } catch {
    return NextResponse.json({ error: "Not found" }, { status: 404 });
  }
}
