import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { db } from "@/db";
import { scheduledScans } from "@/db/schema";
import { eq, desc } from "drizzle-orm";
import { getCurrentUser } from "@/lib/session";
import { hasPermission } from "@/lib/rbac";
import { parseTarget, coerceScanTypes } from "@/lib/validation";
import { computeNextRun } from "@/lib/scheduler";

export const dynamic = "force-dynamic";

const createSchema = z.object({
  target: z.string().min(1).max(253),
  scanTypes: z.array(z.string()).min(1),
  frequency: z.enum(["daily", "weekly", "monthly"]).default("weekly"),
});

export async function GET() {
  const user = await getCurrentUser();
  if (!user) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  const items = await db
    .select()
    .from(scheduledScans)
    .where(eq(scheduledScans.userId, user.id))
    .orderBy(desc(scheduledScans.createdAt));
  return NextResponse.json({ items });
}

export async function POST(req: NextRequest) {
  const user = await getCurrentUser();
  if (!user) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  if (!hasPermission(user.role, "scan:run"))
    return NextResponse.json({ error: "Forbidden: insufficient role to schedule scans." }, { status: 403 });

  const body = await req.json().catch(() => null);
  const parsed = createSchema.safeParse(body);
  if (!parsed.success)
    return NextResponse.json({ error: parsed.error.issues[0].message }, { status: 400 });

  const targetParsed = parseTarget(parsed.data.target);
  if (!targetParsed.ok || !targetParsed.target)
    return NextResponse.json({ error: targetParsed.error || "Invalid target." }, { status: 400 });

  const [item] = await db
    .insert(scheduledScans)
    .values({
      userId: user.id,
      target: targetParsed.target.value,
      scanTypes: coerceScanTypes(parsed.data.scanTypes),
      frequency: parsed.data.frequency,
      enabled: true,
      nextRunAt: computeNextRun(parsed.data.frequency),
    })
    .returning();

  return NextResponse.json({ item }, { status: 201 });
}
