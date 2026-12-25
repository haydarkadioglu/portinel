"use client";

import { useEffect, useState } from "react";
import { Spinner } from "@/components/ui";
import { LocalTime } from "@/components/local-time";

interface ScheduleItem {
  id: string;
  target: string;
  scanTypes: string[];
  frequency: "daily" | "weekly" | "monthly";
  enabled: boolean;
  lastRunAt: string | null;
  nextRunAt: string;
  createdAt: string;
}

const MODULE_PRESETS = [
  { id: "quick", label: "Quick" },
  { id: "deep", label: "Deep" },
  { id: "ssl", label: "SSL" },
  { id: "dns", label: "DNS" },
  { id: "http", label: "HTTP" },
  { id: "waf", label: "WAF" },
  { id: "subdomains", label: "Subdomains" },
  { id: "web", label: "Web Recon" },
];

export function SchedulesManager() {
  const [items, setItems] = useState<ScheduleItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [target, setTarget] = useState("");
  const [frequency, setFrequency] = useState<"daily" | "weekly" | "monthly">("weekly");
  const [selectedModules, setSelectedModules] = useState<string[]>(["quick", "ssl", "http"]);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState("");

  const load = () => {
    setLoading(true);
    fetch("/api/schedules")
      .then((r) => (r.ok ? r.json() : { items: [] }))
      .then((d) => setItems(d.items ?? []))
      .catch(() => setError("Failed to load schedules."))
      .finally(() => setLoading(false));
  };

  useEffect(() => {
    load();
  }, []);

  const toggleModule = (id: string) => {
    setSelectedModules((prev) =>
      prev.includes(id) ? prev.filter((m) => m !== id) : [...prev, id],
    );
  };

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!target.trim() || selectedModules.length === 0) return;
    setSubmitting(true);
    setError("");
    try {
      const res = await fetch("/api/schedules", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          target: target.trim(),
          frequency,
          scanTypes: selectedModules,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        setError(data.error || "Failed to create schedule.");
      } else {
        setTarget("");
        setItems((prev) => [data.item, ...prev]);
      }
    } catch {
      setError("Network error.");
    } finally {
      setSubmitting(false);
    }
  };

  const toggleEnabled = async (item: ScheduleItem) => {
    const next = !item.enabled;
    setItems((prev) => prev.map((x) => (x.id === item.id ? { ...x, enabled: next } : x)));
    await fetch(`/api/schedules/${item.id}`, {
      method: "PATCH",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ enabled: next }),
    });
  };

  const handleDelete = async (id: string) => {
    if (!confirm("Delete this scheduled scan?")) return;
    const res = await fetch(`/api/schedules/${id}`, { method: "DELETE" });
    if (res.ok) setItems((prev) => prev.filter((x) => x.id !== id));
  };

  return (
    <div className="space-y-6">
      <form onSubmit={handleCreate} className="space-y-4">
        {error && (
          <div className="rounded-lg border border-danger/30 bg-danger/10 px-3 py-2 text-xs text-danger">
            {error}
          </div>
        )}
        <div className="grid gap-3 sm:grid-cols-3">
          <input
            value={target}
            onChange={(e) => setTarget(e.target.value)}
            placeholder="example.com or 203.0.113.10"
            className="input sm:col-span-2"
            required
          />
          <select
            value={frequency}
            onChange={(e) => setFrequency(e.target.value as "daily" | "weekly" | "monthly")}
            className="input"
          >
            <option value="daily">Daily</option>
            <option value="weekly">Weekly</option>
            <option value="monthly">Monthly</option>
          </select>
        </div>
        <div className="flex flex-wrap gap-2">
          {MODULE_PRESETS.map((m) => {
            const active = selectedModules.includes(m.id);
            return (
              <button
                key={m.id}
                type="button"
                onClick={() => toggleModule(m.id)}
                className={`rounded-lg border px-2.5 py-1 text-xs transition ${
                  active
                    ? "border-brand/50 bg-brand/15 text-brand"
                    : "border-line text-muted hover:text-ink"
                }`}
              >
                {m.label}
              </button>
            );
          })}
        </div>
        <button
          type="submit"
          disabled={submitting || !target.trim() || selectedModules.length === 0}
          className="btn btn-primary"
        >
          {submitting ? "Creating…" : "+ Add schedule"}
        </button>
      </form>

      <div className="border-t border-line pt-4">
        {loading ? (
          <div className="flex justify-center py-6 text-muted">
            <Spinner className="h-5 w-5" />
          </div>
        ) : items.length === 0 ? (
          <p className="py-4 text-center text-sm text-muted">
            No scheduled scans yet. Add a target above to monitor it automatically.
          </p>
        ) : (
          <div className="space-y-2">
            {items.map((item) => (
              <div
                key={item.id}
                className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-line bg-white/[0.02] p-3.5"
              >
                <div className="min-w-0">
                  <div className="flex items-center gap-2">
                    <span className="font-mono text-sm font-semibold text-brand">
                      {item.target}
                    </span>
                    <span className="badge sev-info capitalize">{item.frequency}</span>
                    {!item.enabled && <span className="badge sev-medium">Paused</span>}
                  </div>
                  <div className="mt-1 text-xs text-muted">
                    {item.scanTypes.join(" · ")} · Next run: <LocalTime value={item.nextRunAt} />
                    {item.lastRunAt && <> · Last: <LocalTime value={item.lastRunAt} /></>}
                  </div>
                </div>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => toggleEnabled(item)}
                    className="btn btn-ghost !py-1 !text-xs"
                  >
                    {item.enabled ? "Pause" : "Resume"}
                  </button>
                  <button
                    type="button"
                    onClick={() => handleDelete(item.id)}
                    className="btn btn-ghost !py-1 !text-xs text-danger hover:bg-danger/10"
                  >
                    Delete
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
