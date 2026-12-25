"use client";

import { useState } from "react";
import Link from "next/link";
import { Card, Spinner } from "@/components/ui";
import { LocalTime } from "@/components/local-time";
import { riskColor } from "@/lib/utils";

interface Option {
  id: string;
  target: string;
  createdAt: string;
  riskScore: number | null;
  grade: string | null;
  openPortCount: number;
}

interface DiffData {
  before: Option;
  after: Option;
  addedPorts: number[];
  removedPorts: number[];
  riskDelta: number;
  newFindings: string[];
  resolvedFindings: string[];
}

export function ScanCompareView({ options }: { options: Option[] }) {
  const [beforeId, setBeforeId] = useState(options[1]?.id || options[0]?.id || "");
  const [afterId, setAfterId] = useState(options[0]?.id || "");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [diff, setDiff] = useState<DiffData | null>(null);

  async function runCompare() {
    if (!beforeId || !afterId) return;
    if (beforeId === afterId) {
      setError("Please select two different scans to compare.");
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const res = await fetch(`/api/scans/compare?a=${encodeURIComponent(beforeId)}&b=${encodeURIComponent(afterId)}`);
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "Comparison failed");
      setDiff(data.diff);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Comparison failed");
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="space-y-6">
      <Card>
        <div className="grid gap-4 md:grid-cols-[1fr_1fr_auto] md:items-end">
          <div>
            <label className="mb-1.5 block text-xs font-medium text-muted">Baseline scan (Before)</label>
            <select
              value={beforeId}
              onChange={(e) => setBeforeId(e.target.value)}
              className="input"
            >
              {options.map((o) => (
                <option key={o.id} value={o.id}>
                  {o.target} — <LocalTime value={o.createdAt} /> (score {o.riskScore ?? "—"}, {o.openPortCount} ports)
                </option>
              ))}
            </select>
          </div>
          <div>
            <label className="mb-1.5 block text-xs font-medium text-muted">Target scan (After)</label>
            <select
              value={afterId}
              onChange={(e) => setAfterId(e.target.value)}
              className="input"
            >
              {options.map((o) => (
                <option key={o.id} value={o.id}>
                  {o.target} — <LocalTime value={o.createdAt} /> (score {o.riskScore ?? "—"}, {o.openPortCount} ports)
                </option>
              ))}
            </select>
          </div>
          <button
            type="button"
            onClick={runCompare}
            disabled={loading || options.length < 2}
            className="btn btn-primary"
          >
            {loading ? <><Spinner /> Comparing…</> : "Compare"}
          </button>
        </div>
        {error && <p className="mt-3 text-xs text-danger">{error}</p>}
      </Card>

      {diff && (
        <div className="space-y-6">
          <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
            <Card className="!py-4">
              <div className="text-xs text-muted">Score delta</div>
              <div
                className={`mt-1 text-2xl font-bold ${diff.riskDelta > 0 ? "text-success" : diff.riskDelta < 0 ? "text-danger" : "text-ink"}`}
              >
                {diff.riskDelta > 0 ? `+${diff.riskDelta}` : diff.riskDelta}
              </div>
              <div className="text-[0.7rem] text-muted">
                <span style={{ color: riskColor(diff.before.riskScore ?? 100) }}>{diff.before.riskScore ?? "—"}</span>
                {" → "}
                <span style={{ color: riskColor(diff.after.riskScore ?? 100) }}>{diff.after.riskScore ?? "—"}</span>
              </div>
            </Card>
            <Card className="!py-4">
              <div className="text-xs text-muted">Added open ports</div>
              <div className="mt-1 text-2xl font-bold text-warning">{diff.addedPorts.length}</div>
              <div className="font-mono text-[0.7rem] text-muted">{diff.addedPorts.join(", ") || "None"}</div>
            </Card>
            <Card className="!py-4">
              <div className="text-xs text-muted">Closed ports</div>
              <div className="mt-1 text-2xl font-bold text-success">{diff.removedPorts.length}</div>
              <div className="font-mono text-[0.7rem] text-muted">{diff.removedPorts.join(", ") || "None"}</div>
            </Card>
            <Card className="!py-4">
              <div className="text-xs text-muted">Findings diff</div>
              <div className="mt-1 text-2xl font-bold text-ink">
                <span className="text-danger">+{diff.newFindings.length}</span>
                {" / "}
                <span className="text-success">-{diff.resolvedFindings.length}</span>
              </div>
              <div className="text-[0.7rem] text-muted">New / resolved</div>
            </Card>
          </div>

          <div className="grid gap-6 lg:grid-cols-2">
            <Card>
              <div className="mb-3 flex items-center justify-between">
                <h3 className="text-sm font-semibold text-danger">New findings ({diff.newFindings.length})</h3>
                <Link href={`/dashboard/scans/${diff.after.id}`} className="text-xs text-brand hover:underline">
                  View after scan →
                </Link>
              </div>
              {diff.newFindings.length === 0 ? (
                <p className="text-xs text-muted">No new findings introduced.</p>
              ) : (
                <ul className="space-y-2 text-xs">
                  {diff.newFindings.map((t) => (
                    <li key={t} className="rounded-lg border border-danger/20 bg-danger/5 px-3 py-2 font-mono text-danger">
                      + {t}
                    </li>
                  ))}
                </ul>
              )}
            </Card>

            <Card>
              <div className="mb-3 flex items-center justify-between">
                <h3 className="text-sm font-semibold text-success">Resolved findings ({diff.resolvedFindings.length})</h3>
                <Link href={`/dashboard/scans/${diff.before.id}`} className="text-xs text-brand hover:underline">
                  View before scan →
                </Link>
              </div>
              {diff.resolvedFindings.length === 0 ? (
                <p className="text-xs text-muted">No previously reported findings resolved.</p>
              ) : (
                <ul className="space-y-2 text-xs">
                  {diff.resolvedFindings.map((t) => (
                    <li key={t} className="rounded-lg border border-success/20 bg-success/5 px-3 py-2 font-mono text-success">
                      ✓ {t}
                    </li>
                  ))}
                </ul>
              )}
            </Card>
          </div>
        </div>
      )}
    </div>
  );
}
