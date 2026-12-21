import Link from "next/link";
import { db } from "@/db";
import { scans } from "@/db/schema";
import { and, eq, desc, ilike, gte } from "drizzle-orm";
import { requireUser } from "@/lib/session";
import { toScanRecord } from "@/lib/scan-service";
import { Card, EmptyState } from "@/components/ui";
import { CopyLink } from "@/components/copy-link";
import { formatDateTime, riskColor } from "@/lib/utils";

export const dynamic = "force-dynamic";

const GRADES = ["all", "A", "B", "C", "D", "F"] as const;
const RANGES = [
  { id: "all", label: "Any date", days: 0 },
  { id: "7d", label: "Last 7 days", days: 7 },
  { id: "30d", label: "Last 30 days", days: 30 },
  { id: "90d", label: "Last 90 days", days: 90 },
] as const;

function sinceDaysAgo(days: number): Date {
  return new Date(Date.now() - days * 86400_000);
}

export default async function ReportsPage({
  searchParams,
}: {
  searchParams: Promise<{ q?: string; grade?: string; range?: string }>;
}) {
  const user = await requireUser();
  const { q, grade, range } = await searchParams;
  const gradeFilter = grade && GRADES.includes(grade as (typeof GRADES)[number]) && grade !== "all" ? grade : undefined;
  const rangeObj = RANGES.find((r) => r.id === range) ?? RANGES[0];
  const since = rangeObj.days > 0 ? sinceDaysAgo(rangeObj.days) : undefined;

  const rows = await db
    .select()
    .from(scans)
    .where(
      and(
        eq(scans.userId, user.id),
        eq(scans.status, "completed"),
        q ? ilike(scans.target, `%${q}%`) : undefined,
        gradeFilter ? eq(scans.grade, gradeFilter) : undefined,
        since ? gte(scans.createdAt, since) : undefined,
      ),
    )
    .orderBy(desc(scans.createdAt))
    .limit(100);
  const records = rows.map(toScanRecord).filter((r) => r.results);
  const sharedCount = records.filter((r) => r.shareToken).length;

  return (
    <div className="mx-auto max-w-6xl space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold tracking-tight">Reports</h1>
          <p className="text-sm text-muted">
            {records.length} completed report{records.length === 1 ? "" : "s"} · {sharedCount} active share link{sharedCount === 1 ? "" : "s"}.
          </p>
        </div>
        <Link href="/dashboard/compare" className="btn btn-ghost">Compare scans →</Link>
      </div>

      <form className="flex flex-wrap gap-2">
        <input
          name="q"
          defaultValue={q}
          placeholder="Search target domain or IP…"
          className="input max-w-xs"
        />
        <select name="grade" defaultValue={gradeFilter || "all"} className="input w-auto">
          <option value="all">All grades</option>
          {GRADES.filter((g) => g !== "all").map((g) => (
            <option key={g} value={g}>Grade {g}</option>
          ))}
        </select>
        <select name="range" defaultValue={rangeObj.id} className="input w-auto">
          {RANGES.map((r) => (
            <option key={r.id} value={r.id}>{r.label}</option>
          ))}
        </select>
        <button type="submit" className="btn btn-ghost">Filter</button>
        {(q || gradeFilter || rangeObj.id !== "all") && (
          <Link href="/dashboard/reports" className="btn btn-ghost text-muted">Reset</Link>
        )}
      </form>

      {records.length === 0 ? (
        <EmptyState
          icon="📄"
          title="No matching reports"
          description={q || gradeFilter || rangeObj.id !== "all" ? "Try clearing your search or filters." : "Completed scans appear here, ready to export or share."}
          action={<Link href="/dashboard/scans/new" className="btn btn-primary">Run a scan</Link>}
        />
      ) : (
        <div className="space-y-3">
          {records.map((r) => (
            <Card key={r.id} className="!py-4">
              <div className="flex flex-wrap items-center gap-4">
                <div className="min-w-0 flex-1 space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <Link href={`/dashboard/scans/${r.id}`} className="font-mono text-sm font-semibold text-brand hover:underline">
                      {r.target}
                    </Link>
                    <span className="rounded bg-white/[0.05] px-1.5 py-0.5 text-[0.65rem] text-muted">
                      {r.scanTypes.join(", ")}
                    </span>
                    {r.shareToken && (
                      <span className="rounded border border-success/30 bg-success/10 px-1.5 py-0.5 text-[0.65rem] text-success">
                        Shared
                      </span>
                    )}
                  </div>
                  <div className="text-xs text-muted">
                    {formatDateTime(r.createdAt)} · {r.openPortCount} open port{r.openPortCount === 1 ? "" : "s"} · {r.scanTypes.length} module{r.scanTypes.length === 1 ? "" : "s"}
                  </div>
                </div>
                <div className="text-right">
                  <div className="text-lg font-bold" style={{ color: riskColor(r.riskScore ?? 100) }}>{r.riskScore}</div>
                  <div className="text-[0.65rem] text-muted">grade {r.grade}</div>
                </div>
                <div className="flex flex-wrap gap-1.5">
                  <a href={`/api/scans/${r.id}/export?format=md`} className="btn btn-ghost !py-1.5 !text-xs">.md</a>
                  <a href={`/api/scans/${r.id}/export?format=json`} className="btn btn-ghost !py-1.5 !text-xs">.json</a>
                  <a href={`/api/scans/${r.id}/export?format=findings`} className="btn btn-ghost !py-1.5 !text-xs">.csv</a>
                  {r.shareToken && (
                    <>
                      <a href={`/r/${r.shareToken}`} target="_blank" rel="noreferrer" className="btn btn-ghost !py-1.5 !text-xs">View</a>
                      <CopyLink token={r.shareToken} />
                    </>
                  )}
                </div>
              </div>
            </Card>
          ))}
        </div>
      )}
    </div>
  );
}
