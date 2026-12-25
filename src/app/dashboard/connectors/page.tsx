import { requireUser } from "@/lib/session";
import { Card, Page, SectionTitle } from "@/components/ui";
import { McpConnectorsPanel } from "@/components/mcp-connectors";

export const dynamic = "force-dynamic";

export default async function ConnectorsPage() {
  await requireUser();
  return (
    <Page title="MCP connectors" subtitle="Connect external tool servers (SSE MCP). Connected tools become available to the AI chat and can be invoked directly.">

      <Card>
        <SectionTitle
          title="Tool servers"
          subtitle="SSE transport · auto-discovers tools on connect"
          icon={<span>🔌</span>}
        />
        <McpConnectorsPanel />
      </Card>
    </Page>
  );
}
