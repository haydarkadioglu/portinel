import { requireUser } from "@/lib/session";
import { Card, SectionTitle } from "@/components/ui";
import { SchedulesManager } from "@/components/schedules-manager";

export const dynamic = "force-dynamic";

export default async function SchedulesPage() {
  await requireUser();
  return (
    <div className="mx-auto max-w-4xl space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight">Scheduled scans</h1>
        <p className="text-sm text-muted">
          Automate recurring reconnaissance scans and get alerted on port, certificate, or risk changes.
        </p>
      </div>
      <Card>
        <SectionTitle
          title="Recurring jobs"
          subtitle="Daily, weekly, or monthly monitoring"
          icon={<span>📅</span>}
        />
        <SchedulesManager />
      </Card>
    </div>
  );
}
