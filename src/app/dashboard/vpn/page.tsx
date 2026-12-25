import { requireUser } from "@/lib/session";
import { Card, Page, SectionTitle } from "@/components/ui";
import { VpnManager } from "@/components/vpn-manager";

export const dynamic = "force-dynamic";

export default async function VpnPage() {
  await requireUser();
  return (
    <Page title="VPN tunnels" subtitle="Connect into a target LAN with an OpenVPN profile, then scan internal hosts from inside the network.">

      <Card>
        <SectionTitle
          title="OpenVPN profiles"
          subtitle="Encrypted at rest · connect to scan RFC1918 / internal ranges"
          icon={<span>📡</span>}
        />
        <VpnManager />
      </Card>
    </Page>
  );
}
