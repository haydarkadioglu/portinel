import Link from "next/link";
import { db } from "@/db";
import { scans } from "@/db/schema";
import { eq, desc, ilike, and } from "drizzle-orm";
import { requireUser } from "@/lib/session";
import { toScanRecord } from "@/lib/scan-service";
import { Card, EmptyState, Page, StatusBadge } from "@/components/ui";
import { ScanRowActions } from "@/components/scan-row-actions";
import { timeAgo, riskColor } from "@/lib/utils";

export const dynamic = "force-dynamic";

const STATUSES = ["all", "completed", "queued", "running", "failed", "archived"] as const;

export default async function HistoryPage({
  searchParams,
}: {
  searchParams: Promise<{ q?: string; status?: string }>;
}) {
  const user = await requireUser();
  const { q, status } = await searchParams;
  const archived = status === "archived";
  const statusFilter = status && STATUSES.includes(status as (typeof STATUSES)[number]) && status !== "all" && !archived ? status : undefined;
  const rows = await db
    .select()
    .from(scans)
    .where(
      and(
        eq(scans.userId, user.id),
        eq(scans.archived, archived),
        q ? ilike(scans.target, `%${q}%`) : undefined,
        statusFilter ? eq(scans.status, statusFilter) : undefined,
      )
    )
    .orderBy(desc(scans.createdAt))
    .limit(100);
  const records = rows.map(toScanRecord);

  return (
    <Page title="Scan history" subtitle={`${records.length}${records.length === 100 ? " most recent" : ""} ${archived ? "archived " : ""}scan${records.length === 1 ? "" : "s"}`}>

      <form className="flex flex-wrap gap-2">
        <input name="q" defaultValue={q} placeholder="Search targets…" aria-label="Search targets" className="input max-w-xs" />
        <select name="status" defaultValue={archived ? "archived" : statusFilter || "all"} aria-label="Status" className="input w-auto">
          <option value="all">All statuses</option>
          <option value="completed">Completed</option>
          <option value="queued">Queued</option>
          <option value="running">Running</option>
          <option value="failed">Failed</option>
          <option value="archived">Archived</option>
        </select>
        <button type="submit" className="btn btn-ghost">Filter</button>
        {(q || statusFilter || archived) && <Link href="/dashboard/scans" className="btn btn-ghost text-muted">Reset</Link>}
      </form>

      {records.length === 0 ? (
        <EmptyState icon="🔍" title="No scans found" description="Adjust your filters or run a new scan." action={<Link href="/dashboard/scans/new" className="btn btn-primary">New scan</Link>} />
      ) : (
        <Card className="overflow-x-auto !p-0">
          <table className="w-full text-sm">
            <thead>
              <tr className="border-b border-line text-left text-xs uppercase tracking-wide text-muted">
                <th className="px-4 py-3 font-medium">Target</th>
                <th className="px-4 py-3 font-medium">Modules</th>
                <th className="px-4 py-3 font-medium">Status</th>
                <th className="px-4 py-3 font-medium">Score</th>
                <th className="px-4 py-3 font-medium">Ports</th>
                <th className="px-4 py-3 font-medium">Date</th>
                <th className="px-4 py-3 text-right font-medium">Actions</th>
              </tr>
            </thead>
            <tbody>
              {records.map((r) => (
                <tr key={r.id} className="border-b border-line/40 transition hover:bg-white/[0.02] last:border-0">
                  <td className="px-4 py-3">
                    <Link href={`/dashboard/scans/${r.id}`} className="font-mono text-[0.8rem] text-brand hover:underline">
                      {r.target}
                    </Link>
                    <div className="text-[0.7rem] text-muted">{r.targetType}</div>
                  </td>
                  <td className="px-4 py-3 text-xs text-muted">{r.scanTypes.length} module{r.scanTypes.length === 1 ? "" : "s"}</td>
                  <td className="px-4 py-3">
                    <StatusBadge status={r.status} />
                  </td>
                  <td className="px-4 py-3">
                    {r.riskScore !== null ? (
                      <span className="font-semibold" style={{ color: riskColor(r.riskScore) }}>{r.riskScore} · {r.grade}</span>
                    ) : "—"}
                  </td>
                  <td className="px-4 py-3 text-muted">{r.openPortCount}</td>
                  <td className="whitespace-nowrap px-4 py-3 text-muted">{timeAgo(r.createdAt)}</td>
                  <td className="px-4 py-3">
                    <ScanRowActions id={r.id} target={r.target} scanTypes={r.scanTypes} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </Card>
      )}
    </Page>
  );
}
