import Link from "next/link";
import { db } from "@/db";
import { scans } from "@/db/schema";
import { and, eq, desc } from "drizzle-orm";
import { requireUser } from "@/lib/session";
import { toScanRecord } from "@/lib/scan-service";
import { EmptyState, Page } from "@/components/ui";
import { ScanCompareView } from "@/components/scan-compare-view";

export const dynamic = "force-dynamic";

export default async function CompareScansPage() {
  const user = await requireUser();
  const rows = await db
    .select()
    .from(scans)
    .where(and(eq(scans.userId, user.id), eq(scans.status, "completed")))
    .orderBy(desc(scans.createdAt))
    .limit(50);

  const options = rows
    .map(toScanRecord)
    .filter((r) => r.results)
    .map((r) => ({
      id: r.id,
      target: r.target,
      createdAt: r.createdAt,
      riskScore: r.riskScore,
      grade: r.grade,
      openPortCount: r.openPortCount,
    }));

  return (
    <Page title="Compare scans" subtitle="Side-by-side diff of open ports, security score and findings between two completed scans.">

      {options.length < 2 ? (
        <EmptyState
          icon="⚖️"
          title="Need at least two completed scans"
          description="Run two scans to compare added/closed ports and new/resolved findings."
          action={<Link href="/dashboard/scans/new" className="btn btn-primary">Run a scan</Link>}
        />
      ) : (
        <ScanCompareView options={options} />
      )}
    </Page>
  );
}
