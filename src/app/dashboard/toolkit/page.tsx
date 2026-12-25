import { requireUser } from "@/lib/session";
import { Page } from "@/components/ui";
import { CtfToolkit } from "@/components/ctf-toolkit";

export const dynamic = "force-dynamic";

export default async function ToolkitPage() {
  await requireUser();
  return (
    <Page title="CTF toolkit" subtitle="Decode, decrypt and analyse payloads — a CyberChef-style multi-tool for CTF challenges and security work.">
      <CtfToolkit />
    </Page>
  );
}
