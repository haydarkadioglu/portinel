"use client";

import Link from "next/link";
import { useEffect, useRef, useState } from "react";
import { Card, Page, Spinner, StatusBadge } from "@/components/ui";
import { runBatch, type BatchItem } from "@/lib/batch";
import type { ScanRecord } from "@/lib/types";
import { riskColor } from "@/lib/utils";

export interface BatchOptions {
  scanTypes: string[];
  intensity: string;
  ports?: string;
}

// The server gives up on a scan after 50 seconds; past this one is not coming back.
const GIVE_UP_MS = 120_000;
const wait = (ms: number) => new Promise((r) => setTimeout(r, ms));

async function startScan(target: string, options: BatchOptions): Promise<string> {
  for (let attempt = 0; ; attempt++) {
    const res = await fetch("/api/scans", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ target, ...options }),
    });
    if (res.status === 429 && attempt < 5) {
      await wait(Math.max(Number(res.headers.get("retry-after")) || 0, 3) * 1000);
      continue;
    }
    const data = await res.json().catch(() => ({}));
    if (!res.ok || !data.scan?.id) throw new Error(data.error || `Request failed (${res.status}).`);
    return data.scan.id;
  }
}

/** Follows the live stream until it ends, or until `ms` have passed. */
function followStream(id: string, ms: number, onProgress: (message: string, progress: number) => void): Promise<void> {
  return new Promise((resolve) => {
    const es = new EventSource(`/api/scans/${id}/stream`);
    const done = () => {
      clearTimeout(timer);
      es.close();
      resolve();
    };
    const timer = setTimeout(done, ms);
    es.onerror = done;
    es.onmessage = (ev) => {
      try {
        const p = JSON.parse(ev.data) as { status: string; message: string; progress: number };
        onProgress(p.message, p.progress);
        if (p.status === "completed" || p.status === "failed") done();
      } catch {
        /* ignore malformed */
      }
    };
  });
}

async function scanOne(
  target: string,
  options: BatchOptions,
  update: (patch: Partial<BatchItem>) => void,
): Promise<Partial<BatchItem>> {
  const scanId = await startScan(target, options);
  update({ scanId });
  const deadline = Date.now() + GIVE_UP_MS;
  while (Date.now() < deadline) {
    await followStream(scanId, deadline - Date.now(), (message, progress) => update({ message, progress }));
    // The stream can drop early, so the stored scan decides whether it is over.
    const res = await fetch(`/api/scans/${scanId}`).catch(() => null);
    const scan: ScanRecord | undefined = res?.ok ? (await res.json()).scan : undefined;
    if (scan?.status === "failed") throw new Error(scan.error || "Scan failed.");
    if (scan?.status === "completed")
      return { score: scan.riskScore, grade: scan.grade, findings: scan.results?.findings.length };
    await wait(3000);
  }
  throw new Error("No result in time. Open the scan to check it again.");
}

export function BatchScan({ targets, options, onReset }: { targets: string[]; options: BatchOptions; onReset: () => void }) {
  const [items, setItems] = useState<BatchItem[]>(() => targets.map((target) => ({ target, status: "waiting" })));
  const [running, setRunning] = useState(true);
  const [stopping, setStopping] = useState(false);
  const stop = useRef(false);
  const started = useRef(false);

  useEffect(() => {
    stop.current = false;
    if (!started.current) {
      started.current = true;
      void runBatch(
        targets,
        (target, update) => scanOne(target, options, update),
        (index, patch) => setItems((prev) => prev.map((item, i) => (i === index ? { ...item, ...patch } : item))),
        () => stop.current,
      ).then(() => setRunning(false));
    }
    return () => {
      stop.current = true;
    };
  }, [targets, options]);

  // Closing the tab ends the queue, so ask first.
  useEffect(() => {
    if (!running) return;
    const warn = (e: BeforeUnloadEvent) => e.preventDefault();
    window.addEventListener("beforeunload", warn);
    return () => window.removeEventListener("beforeunload", warn);
  }, [running]);

  const count = (status: BatchItem["status"]) => items.filter((i) => i.status === status).length;
  const finished = count("completed") + count("failed");

  return (
    <Page
      title={running ? "Scanning your list" : "List finished"}
      subtitle={`${finished} of ${items.length} scanned${count("failed") ? ` · ${count("failed")} failed` : ""}${count("skipped") ? ` · ${count("skipped")} skipped` : ""}`}
      action={
        running ? (
          <button
            type="button"
            disabled={stopping}
            onClick={() => {
              stop.current = true;
              setStopping(true);
            }}
            className="btn btn-ghost"
          >
            {stopping ? "Stopping after this one…" : "Stop after this one"}
          </button>
        ) : (
          <>
            <button type="button" onClick={onReset} className="btn btn-ghost">Scan another list</button>
            <Link href="/dashboard/scans" className="btn btn-primary">Scan history</Link>
          </>
        )
      }
    >
      {running && (
        <p className="rounded-xl border border-line bg-white/[0.02] p-4 text-xs text-muted">
          Keep this page open: the next site starts from here. Reports open in a new tab.
        </p>
      )}
      <Card className="overflow-x-auto !p-0">
        <table className="w-full text-sm">
          <thead>
            <tr className="border-b border-line text-left text-xs uppercase tracking-wide text-muted">
              <th className="px-4 py-3 font-medium">Target</th>
              <th className="px-4 py-3 font-medium">Status</th>
              <th className="px-4 py-3 font-medium">Score</th>
              <th className="px-4 py-3 font-medium">Findings</th>
            </tr>
          </thead>
          <tbody>
            {items.map((item) => (
              <tr key={item.target} className="border-b border-line/40 last:border-0">
                <td className="px-4 py-3 font-mono text-[0.8rem]">
                  {item.scanId ? (
                    <Link href={`/dashboard/scans/${item.scanId}`} target="_blank" className="text-brand hover:underline">{item.target}</Link>
                  ) : (
                    item.target
                  )}
                </td>
                <td className="px-4 py-3">
                  <span className="flex items-center gap-2">
                    <StatusBadge status={item.status} />
                    {item.status === "running" && <Spinner className="h-3.5 w-3.5 shrink-0 text-brand" />}
                    {item.status === "running" && <span className="text-xs text-muted">{item.progress ? `${item.progress}% · ` : ""}{item.message}</span>}
                    {item.status === "failed" && <span className="text-xs text-danger">{item.message}</span>}
                  </span>
                </td>
                <td className="px-4 py-3">
                  {item.score != null ? (
                    <span className="font-semibold" style={{ color: riskColor(item.score) }}>{item.score} · {item.grade}</span>
                  ) : "—"}
                </td>
                <td className="px-4 py-3 text-muted">{item.findings ?? "—"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </Card>
    </Page>
  );
}
