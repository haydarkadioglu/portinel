import { requireUser } from "@/lib/session";
import { Card, Page, SectionTitle } from "@/components/ui";
import { SchedulesManager } from "@/components/schedules-manager";

export const dynamic = "force-dynamic";

export default async function SchedulesPage() {
  await requireUser();
  return (
    <Page title="Scheduled scans" subtitle="Automate recurring reconnaissance scans and get alerted on port, certificate, or risk changes.">
      <Card>
        <SectionTitle
          title="Recurring jobs"
          subtitle="Daily, weekly, or monthly monitoring"
          icon={<span>📅</span>}
        />
        <SchedulesManager />
      </Card>
    </Page>
  );
}
