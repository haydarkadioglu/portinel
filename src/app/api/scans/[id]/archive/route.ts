import { NextRequest, NextResponse } from "next/server";
import { db } from "@/db";
import { scans } from "@/db/schema";
import { eq, and } from "drizzle-orm";
import { getCurrentUser } from "@/lib/session";

export const dynamic = "force-dynamic";

export async function POST(
  req: NextRequest,
  { params }: { params: Promise<{ id: string }> },
) {
  const user = await getCurrentUser();
  if (!user) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  const { id } = await params;
  const restore = req.nextUrl.searchParams.get("restore") === "1";

  try {
    await db
      .update(scans)
      .set({ archived: !restore })
      .where(and(eq(scans.id, id), eq(scans.userId, user.id)));

    return NextResponse.redirect(new URL(restore ? `/dashboard/scans/${id}` : "/dashboard/scans", req.url), 303);
  } catch (err) {
    console.error("[archive] error:", err);
    return NextResponse.json({ error: "Failed to update the scan." }, { status: 500 });
  }
}
