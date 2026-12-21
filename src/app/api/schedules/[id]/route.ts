import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { db } from "@/db";
import { scheduledScans } from "@/db/schema";
import { and, eq } from "drizzle-orm";
import { getCurrentUser } from "@/lib/session";
import { hasPermission } from "@/lib/rbac";
import { computeNextRun } from "@/lib/scheduler";

export const dynamic = "force-dynamic";

const patchSchema = z.object({
  enabled: z.boolean().optional(),
  frequency: z.enum(["daily", "weekly", "monthly"]).optional(),
});

export async function PATCH(
  req: NextRequest,
  { params }: { params: Promise<{ id: string }> },
) {
  const user = await getCurrentUser();
  if (!user) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  if (!hasPermission(user.role, "scan:run"))
    return NextResponse.json({ error: "Forbidden" }, { status: 403 });

  const { id } = await params;
  const body = await req.json().catch(() => null);
  const parsed = patchSchema.safeParse(body);
  if (!parsed.success)
    return NextResponse.json({ error: parsed.error.issues[0].message }, { status: 400 });

  const patch: Partial<typeof scheduledScans.$inferInsert> = {};
  if (parsed.data.enabled !== undefined) patch.enabled = parsed.data.enabled;
  if (parsed.data.frequency !== undefined) {
    patch.frequency = parsed.data.frequency;
    patch.nextRunAt = computeNextRun(parsed.data.frequency);
  }
  if (Object.keys(patch).length === 0)
    return NextResponse.json({ error: "Nothing to update." }, { status: 400 });

  const [item] = await db
    .update(scheduledScans)
    .set(patch)
    .where(and(eq(scheduledScans.id, id), eq(scheduledScans.userId, user.id)))
    .returning();
  if (!item) return NextResponse.json({ error: "Schedule not found." }, { status: 404 });
  return NextResponse.json({ item });
}

export async function DELETE(
  _req: NextRequest,
  { params }: { params: Promise<{ id: string }> },
) {
  const user = await getCurrentUser();
  if (!user) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  const { id } = await params;
  const [deleted] = await db
    .delete(scheduledScans)
    .where(and(eq(scheduledScans.id, id), eq(scheduledScans.userId, user.id)))
    .returning({ id: scheduledScans.id });
  if (!deleted) return NextResponse.json({ error: "Schedule not found." }, { status: 404 });
  return NextResponse.json({ ok: true });
}
