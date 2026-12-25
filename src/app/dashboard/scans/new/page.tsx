"use client";

import { useState, type FormEvent } from "react";
import { useRouter, useSearchParams } from "next/navigation";
import Link from "next/link";
import { SCAN_TYPE_OPTIONS } from "@/lib/validation";
import { MAX_BATCH, splitTargets } from "@/lib/batch";
import { BatchScan, type BatchOptions } from "@/components/batch-scan";
import { Page, Spinner } from "@/components/ui";

export default function NewScanPage() {
  // Keyed so that a new target from the header search refills the form.
  const params = useSearchParams();
  return <NewScanForm key={params.toString()} params={params} />;
}

function typesFrom(value: string | null): string[] {
  const known = new Set(SCAN_TYPE_OPTIONS.map((o) => o.id));
  const types = (value ?? "").split(",").filter((t) => known.has(t));
  return types.length ? types : ["quick"];
}

function NewScanForm({ params }: { params: ReturnType<typeof useSearchParams> }) {
  const router = useRouter();
  const [target, setTarget] = useState(params.get("target") || "");
  const [selected, setSelected] = useState<string[]>(() => typesFrom(params.get("types")));
  const [intensity, setIntensity] = useState("normal");
  const [ports, setPorts] = useState("");
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [batch, setBatch] = useState<{ targets: string[]; options: BatchOptions } | null>(null);
  const list = splitTargets(target);

  function toggle(id: string) {
    setSelected((s) =>
      s.includes(id) ? s.filter((x) => x !== id) : [...s, id],
    );
  }
  function preset(name: string) {
    if (name === "quick") setSelected(["quick"]);
    if (name === "deep") setSelected(["deep"]);
    if (name === "stealth") setSelected(["stealth"]);
  }

  async function onSubmit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    setError("");
    if (list.invalid.length) {
      setError(`Not a valid or allowed target: ${list.invalid.join(", ")}`);
      return;
    }
    if (!list.targets.length) {
      setError("Enter at least one target.");
      return;
    }
    if (list.targets.length > MAX_BATCH) {
      setError(`Up to ${MAX_BATCH} targets at a time; this list has ${list.targets.length}.`);
      return;
    }
    if (list.targets.length > 1) {
      setBatch({ targets: list.targets, options: { scanTypes: selected, intensity, ports: ports || undefined } });
      return;
    }
    setLoading(true);
    try {
      const res = await fetch("/api/scans", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          target: list.targets[0],
          scanTypes: selected,
          intensity,
          ports: ports || undefined,
        }),
      });
      let data: { error?: string; scan?: { id: string } } = {};
      try {
        data = await res.json();
      } catch {
        data = {};
      }
      if (!res.ok || !data.scan?.id) {
        setError(data.error || `Request failed (${res.status}).`);
        setLoading(false);
        return;
      }
      // The scan page shows live progress and turns into the result.
      router.push(`/dashboard/scans/${data.scan.id}`);
    } catch {
      setError("Could not reach the server. Check your connection.");
      setLoading(false);
    }
  }

  if (batch) return <BatchScan targets={batch.targets} options={batch.options} onReset={() => setBatch(null)} />;

  return (
    <Page title="New scan" subtitle="Enter one or more targets and choose what to check.">
      <div className="rounded-xl border border-warning/30 bg-warning/5 p-4 text-xs leading-relaxed text-warning">
        <span className="mb-1 block font-semibold">Only scan what you are allowed to</span>
        By launching this scan, you acknowledge that you have explicit authorization to probe the target system. 
        Unauthorized scanning may violate computer misuse laws (such as the CFAA in the US or local cyber laws). 
        You assume all liability and responsibility for any actions performed using this tool.
      </div>

      <form onSubmit={onSubmit} className="panel space-y-6 p-6">
        <div>
          <label htmlFor="target" className="mb-1.5 block text-xs font-medium text-muted">Targets</label>
          <textarea
            id="target"
            value={target}
            onChange={(e) => setTarget(e.target.value)}
            placeholder="example.com, example.org, 8.8.8.8"
            rows={Math.min(8, Math.max(2, target.split("\n").length))}
            className="input block font-mono"
            required
          />
          <p className="mt-1.5 text-xs text-muted">Domains, hostnames or IP addresses, separated by commas or new lines. Up to {MAX_BATCH}, scanned one after another. From a CIDR range such as 192.168.1.0/24, only the typed address is scanned.</p>
        </div>

        <div>
          <div className="mb-2 flex items-center justify-between">
            <span className="text-xs font-medium text-muted">Scan modules · {selected.length} selected</span>
            <div className="flex gap-1.5">
              {["quick", "deep", "stealth"].map((p) => (
                <button key={p} type="button" onClick={() => preset(p)} className="rounded-md border border-line px-2 py-1 text-[0.7rem] capitalize text-muted transition hover:border-brand/50 hover:text-brand">
                  {p}
                </button>
              ))}
            </div>
          </div>
          <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
            {SCAN_TYPE_OPTIONS.map((opt) => (
              <button
                key={opt.id}
                type="button"
                data-active={selected.includes(opt.id)}
                aria-pressed={selected.includes(opt.id)}
                onClick={() => toggle(opt.id)}
                className="chip justify-start !rounded-lg !px-3 !py-2.5 text-left"
              >
                <span className="text-base">{opt.icon}</span>
                <span className="min-w-0">
                  <span className="block text-xs font-semibold">{opt.label}</span>
                  <span className="block text-[0.7rem] text-muted">{opt.description}</span>
                </span>
              </button>
            ))}
          </div>
        </div>

        <button type="button" onClick={() => setShowAdvanced((v) => !v)} className="text-xs font-semibold text-brand">
          {showAdvanced ? "− Hide" : "+ Show"} advanced options
        </button>
        {showAdvanced && (
          <div className="space-y-4 rounded-xl border border-line bg-black/20 p-4">
            <div>
              <span className="mb-1.5 block text-xs font-medium text-muted">Intensity</span>
              <div className="flex gap-2">
                {["light", "normal", "aggressive"].map((i) => (
                  <button key={i} type="button" data-active={intensity === i} aria-pressed={intensity === i} onClick={() => setIntensity(i)} className="chip flex-1 justify-center capitalize">
                    {i}
                  </button>
                ))}
              </div>
            </div>
            <div>
              <label htmlFor="ports" className="mb-1.5 block text-xs font-medium text-muted">Specific ports (optional)</label>
              <input id="ports" value={ports} onChange={(e) => setPorts(e.target.value)} placeholder="e.g. 22,80,443 or 1-1000" className="input font-mono" />
            </div>
          </div>
        )}

        {error && <div className="rounded-lg border border-danger/30 bg-danger/10 px-3 py-2 text-sm text-danger">{error}</div>}

        <div className="flex gap-3">
          <button type="submit" disabled={loading || selected.length === 0} className="btn btn-primary flex-1">
            {loading ? <><Spinner className="h-4 w-4" /> Starting…</> : list.targets.length > 1 ? `Scan ${list.targets.length} targets` : "Launch scan"}
          </button>
          <Link href="/dashboard/scans" className="btn btn-ghost">Cancel</Link>
        </div>
      </form>
    </Page>
  );
}
