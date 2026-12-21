import { NextRequest, NextResponse } from "next/server";
import { db } from "@/db";
import { apiKeys, users } from "@/db/schema";
import { and, eq, sql } from "drizzle-orm";
import { hashApiKey } from "@/lib/auth";
import { getCurrentUser } from "@/lib/session";
import { hasPermission } from "@/lib/rbac";
import { rateLimit } from "@/lib/ratelimit";
import { scanRequestSchema, coerceScanTypes } from "@/lib/validation";
import { createScan, listScans, ServiceError } from "@/lib/scan-service";

export const dynamic = "force-dynamic";
export const maxDuration = 60;

interface AuthResult {
  userId: string;
  role: string;
  scopes: string[];
  via: "session" | "apikey";
  ok: boolean;
  status?: number;
  error?: string;
}

async function authV1(req: NextRequest, requiredScope: "scans:read" | "scans:run"): Promise<AuthResult> {
  const apiKey = req.headers.get("x-api-key");
  if (apiKey?.startsWith("pt_live_")) {
    const hash = hashApiKey(apiKey);
    const [row] = await db
      .select({ apiKeys, users })
      .from(apiKeys)
      .innerJoin(users, eq(apiKeys.userId, users.id))
      .where(and(eq(apiKeys.keyHash, hash), eq(apiKeys.revoked, false)))
      .limit(1);
    if (!row || row.users.status !== "active")
      return { userId: "", role: "", scopes: [], via: "apikey", ok: false, status: 401, error: "Invalid or revoked API key." };
    const scopes = row.apiKeys.scopes ?? [];
    if (!scopes.includes(requiredScope))
      return { userId: "", role: row.users.role, scopes, via: "apikey", ok: false, status: 403, error: `API key missing required scope: ${requiredScope}` };
    const cap = row.apiKeys.ratePerHour || 100;
    const limited = rateLimit(`v1key:${row.apiKeys.id}`, cap, cap / 3600);
    if (!limited.ok)
      return { userId: "", role: "", scopes: [], via: "apikey", ok: false, status: 429, error: "API rate limit exceeded." };
    await db
      .update(apiKeys)
      .set({ lastUsedAt: new Date(), requests: sql`${apiKeys.requests} + 1` })
      .where(eq(apiKeys.id, row.apiKeys.id));
    return { userId: row.users.id, role: row.users.role, scopes, via: "apikey", ok: true };
  }
  const user = await getCurrentUser();
  if (!user)
    return { userId: "", role: "", scopes: [], via: "session", ok: false, status: 401, error: "Authenticate with X-API-Key or a session cookie." };
  const limited = rateLimit(`v1:${user.id}`, 120, 2);
  if (!limited.ok)
    return { userId: "", role: "", scopes: [], via: "session", ok: false, status: 429, error: "API rate limit exceeded." };
  return { userId: user.id, role: user.role, scopes: ["scans:read", "scans:run"], via: "session", ok: true };
}

export async function GET(req: NextRequest) {
  const auth = await authV1(req, "scans:read");
  if (!auth.ok) return NextResponse.json({ error: auth.error }, { status: auth.status });
  if (!hasPermission(auth.role, "scan:read"))
    return NextResponse.json({ error: "Forbidden" }, { status: 403 });
  const { searchParams } = new URL(req.url);
  const limit = Math.min(Math.max(Number(searchParams.get("limit") || 25), 1), 100);
  const target = searchParams.get("target") || undefined;
  const items = await listScans(auth.userId, { limit, target });
  return NextResponse.json({ scans: items });
}

export async function POST(req: NextRequest) {
  const auth = await authV1(req, "scans:run");
  if (!auth.ok) return NextResponse.json({ error: auth.error }, { status: auth.status });
  if (!hasPermission(auth.role, "scan:run"))
    return NextResponse.json({ error: "Forbidden: insufficient role to run scans." }, { status: 403 });
  const body = await req.json().catch(() => null);
  const parsed = scanRequestSchema.safeParse(body);
  if (!parsed.success)
    return NextResponse.json({ error: parsed.error.issues[0].message }, { status: 400 });
  try {
    const scan = await createScan(auth.userId, {
      target: parsed.data.target,
      scanTypes: coerceScanTypes(parsed.data.scanTypes),
      ports: parsed.data.ports,
      intensity: parsed.data.intensity,
    });
    return NextResponse.json({ scan }, { status: 201 });
  } catch (e) {
    const status = e instanceof ServiceError ? e.status : 500;
    const message = e instanceof Error ? e.message : "Scan failed";
    return NextResponse.json({ error: message }, { status });
  }
}
