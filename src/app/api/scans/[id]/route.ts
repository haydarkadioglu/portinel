import { randomUUID } from "node:crypto";
import { NextRequest, NextResponse } from "next/server";
import { db } from "@/db";
import { scans } from "@/db/schema";
import { and, eq, sql } from "drizzle-orm";
import { getCurrentUser } from "@/lib/session";
import { hasPermission } from "@/lib/rbac";
import { getScan, toScanRecord } from "@/lib/scan-service";

export const dynamic = "force-dynamic";

export async function GET(
  _req: NextRequest,
  { params }: { params: Promise<{ id: string }> },
) {
  const user = await getCurrentUser();
  if (!user) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  const { id } = await params;
  const scan = await getScan(id, user.id);
  if (!scan) return NextResponse.json({ error: "Scan not found" }, { status: 404 });
  return NextResponse.json({ scan });
}

export async function PATCH(
  req: NextRequest,
  { params }: { params: Promise<{ id: string }> },
) {
  const user = await getCurrentUser();
  if (!user) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  const { id } = await params;
  const body = await req.json().catch(() => null);
  const archived = typeof body?.archived === "boolean" ? body.archived : undefined;
  const shared = typeof body?.shared === "boolean" ? body.shared : undefined;
  if (archived === undefined && shared === undefined)
    return NextResponse.json({ error: "Nothing to update." }, { status: 400 });

  const [updated] = await db
    .update(scans)
    .set({
      ...(archived !== undefined && { archived }),
      // Dropping the token kills the old link; sharing again makes a new one.
      ...(shared === false && { shareToken: null }),
      ...(shared === true && { shareToken: sql`coalesce(${scans.shareToken}, ${randomUUID().replace(/-/g, "")})` }),
    })
    .where(and(eq(scans.id, id), eq(scans.userId, user.id)))
    .returning();
  if (!updated) return NextResponse.json({ error: "Scan not found" }, { status: 404 });
  return NextResponse.json({ scan: toScanRecord(updated) });
}

export async function DELETE(
  _req: NextRequest,
  { params }: { params: Promise<{ id: string }> },
) {
  const user = await getCurrentUser();
  if (!user) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  if (!hasPermission(user.role, "scan:delete"))
    return NextResponse.json({ error: "Forbidden: insufficient role to delete scans." }, { status: 403 });
  const { id } = await params;
  const [deleted] = await db
    .delete(scans)
    .where(and(eq(scans.id, id), eq(scans.userId, user.id)))
    .returning({ id: scans.id });
  if (!deleted) return NextResponse.json({ error: "Scan not found" }, { status: 404 });
  return NextResponse.json({ ok: true, id: deleted.id });
}
