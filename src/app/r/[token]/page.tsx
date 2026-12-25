import Link from "next/link";
import { notFound } from "next/navigation";
import { getReportForLink } from "@/lib/scan-service";
import { getCurrentUser } from "@/lib/session";
import { Logo, SeverityBadge, Card } from "@/components/ui";
import { RiskGauge, FindingsDonut } from "@/components/charts";
import { ConfidenceBadge, IncompleteChecks, ProofBlock } from "@/components/finding-evidence";
import { PrintButton } from "@/components/print-button";
import { LocalTime } from "@/components/local-time";
import type { Severity } from "@/lib/types";

export const dynamic = "force-dynamic";
// Reports list weaknesses, so search engines must not index them.
export const metadata = { robots: { index: false, follow: false }, referrer: "no-referrer" as const };

export default async function SharedReportPage({
  params,
}: {
  params: Promise<{ token: string }>;
}) {
  const { token } = await params;
  const viewer = await getCurrentUser().catch(() => null);
  const scan = await getReportForLink(token, viewer?.id);
  if (!scan || !scan.results) notFound();
  const r = scan.results;
  const openPorts = r.ports.filter((p) => p.state === "open");
  const counts: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of r.findings) counts[f.severity]++;

  return (
    <div className="min-h-screen">
      <header className="border-b border-line bg-surface/60 backdrop-blur">
        <div className="mx-auto flex max-w-4xl items-center justify-between gap-3 px-4 py-4 sm:px-6">
          <Logo />
          <div className="flex items-center gap-2">
            <PrintButton />
            <Link href="/" className="btn btn-ghost hidden !py-1.5 !text-xs sm:inline-flex">Portinel</Link>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-4xl space-y-6 px-4 py-8 sm:px-6 sm:py-10">
        <div className="flex flex-wrap items-end justify-between gap-4">
          <div>
            <div className="text-xs uppercase tracking-widest text-brand">Security Report</div>
            <h1 className="mt-1 break-all font-mono text-2xl font-bold sm:text-3xl">{scan.target}</h1>
            <p className="mt-1 text-sm text-muted"><LocalTime value={scan.createdAt} /> · {scan.scanTypes.join(", ")}</p>
          </div>
          <div className="flex items-center gap-6">
            <RiskGauge score={r.risk.score} grade={r.risk.grade} size={150} />
          </div>
        </div>

        <Card>
          <h2 className="mb-2 font-semibold">Executive summary</h2>
          <p className="text-sm leading-relaxed text-ink/90">{r.ai.executiveSummary}</p>
          <div className="mt-4 grid gap-3 text-xs sm:grid-cols-3">
            <Meta label="Attack surface" value={r.ai.attackSurface.level} />
            <Meta label="Open ports" value={`${openPorts.length}`} />
            <Meta label="Findings" value={`${r.findings.length}`} />
          </div>
        </Card>

        <IncompleteChecks errors={r.meta.errors} />

        <div className="grid gap-6 md:grid-cols-2">
          <Card>
            <h2 className="mb-3 font-semibold">Findings by severity</h2>
            <FindingsDonut counts={counts} />
          </Card>
          <Card>
            <h2 className="mb-3 font-semibold">Score breakdown</h2>
            <div className="space-y-1.5">
              {r.risk.deductions.length === 0 && <p className="text-sm text-success">No deductions.</p>}
              {r.risk.deductions.map((d, i) => (
                <div key={i} className="flex items-center justify-between text-xs">
                  <span className="text-muted">{d.reason}</span>
                  <span className="font-mono text-danger">-{d.points}</span>
                </div>
              ))}
            </div>
          </Card>
        </div>

        <Card>
          <h2 className="mb-3 font-semibold">Key findings ({r.findings.length})</h2>
          <div className="space-y-2">
            {r.findings
              .slice()
              .sort((a, b) => ["critical", "high", "medium", "low", "info"].indexOf(a.severity) - ["critical", "high", "medium", "low", "info"].indexOf(b.severity))
              .map((f) => (
                <div key={f.id} className="rounded-lg border border-line bg-white/[0.02] p-3 space-y-1.5">
                  <div className="flex flex-wrap items-center gap-2">
                    <SeverityBadge severity={f.severity} />
                    <span className="text-sm font-medium">{f.title}</span>
                    <ConfidenceBadge confidence={f.confidence} />
                    {f.cvss !== undefined && f.cvss > 0 && (
                      <span className="ml-auto rounded border border-line px-1.5 py-0.5 font-mono text-[0.65rem] text-muted">
                        CVSS {f.cvss}
                      </span>
                    )}
                  </div>
                  <p className="text-xs text-muted">{f.description}</p>
                  {f.detectionMethod && (
                    <p className="text-xs">
                      <span className="font-semibold text-brand">How it was detected:</span>{" "}
                      <span className="text-ink/85">{f.detectionMethod}</span>
                    </p>
                  )}
                  {f.evidence && (
                    <p className="text-xs">
                      <span className="font-semibold text-muted">Evidence:</span>{" "}
                      <code className="break-all font-mono text-[0.7rem] text-brand">{f.evidence}</code>
                    </p>
                  )}
                  {f.proof && <ProofBlock proof={f.proof} />}
                  {f.impact && (
                    <p className="text-xs">
                      <span className="font-semibold text-muted">Impact:</span> {f.impact}
                    </p>
                  )}
                  <p className="text-xs"><span className="font-semibold text-success">Fix:</span> {f.recommendation}</p>
                </div>
              ))}
          </div>
        </Card>

        <Card>
          <h2 className="mb-3 font-semibold">Open ports ({openPorts.length})</h2>
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead><tr className="border-b border-line text-left text-xs text-muted"><th className="py-2 pr-4">Port</th><th className="py-2 pr-4">Service</th><th className="py-2 pr-4">Product</th></tr></thead>
              <tbody>
                {openPorts.map((p) => (
                  <tr key={p.port} className="border-b border-line/40 last:border-0">
                    <td className="py-2 pr-4 font-mono">{p.port}/tcp</td>
                    <td className="py-2 pr-4">{p.service}</td>
                    <td className="py-2 pr-4 text-muted">{p.product ? `${p.product}${p.version ? ` ${p.version}` : ""}` : "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>

        <footer className="pt-4 text-center text-xs text-muted">
          Generated by Portinel · automated cyber reconnaissance · score {r.risk.score} (grade {r.risk.grade})
        </footer>
      </main>
    </div>
  );
}

function Meta({ label, value }: { label: string; value: string }) {
  return (
    <div className="rounded-lg border border-line bg-white/[0.02] p-3">
      <div className="text-lg font-bold">{value}</div>
      <div className="text-[0.65rem] text-muted">{label}</div>
    </div>
  );
}
