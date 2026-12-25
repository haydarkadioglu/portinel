import { NextResponse } from "next/server";
import { and, eq, isNotNull } from "drizzle-orm";
import { db } from "@/db";
import { scans } from "@/db/schema";
import { getCurrentUser } from "@/lib/session";

export const dynamic = "force-dynamic";

/** Turns off every public report link of the current user. */
export async function POST() {
  const user = await getCurrentUser();
  if (!user) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  const rows = await db
    .update(scans)
    .set({ shareToken: null })
    .where(and(eq(scans.userId, user.id), isNotNull(scans.shareToken)))
    .returning({ id: scans.id });
  return NextResponse.json({ ok: true, count: rows.length });
}
