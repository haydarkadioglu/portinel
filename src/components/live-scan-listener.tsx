"use client";

import { useEffect, useRef, useState } from "react";
import { useRouter } from "next/navigation";

interface LogEntry {
  ts: string;
  stage: string;
  message: string;
  progress: number;
}

function fmtTime(ms: number): string {
  const d = new Date(ms);
  return d.toTimeString().slice(0, 8);
}

const STAGE_COLOR: Record<string, string> = {
  init: "text-muted",
  resolve: "text-cyan-300",
  dns: "text-sky-300",
  ports: "text-indigo-300",
  ssl: "text-emerald-300",
  http: "text-teal-300",
  waf: "text-amber-300",
  web: "text-violet-300",
  subdomains: "text-fuchsia-300",
  analysis: "text-brand",
  done: "text-success",
  error: "text-danger",
};

export function LiveScanListener({ scanId, initialStatus }: { scanId: string; initialStatus: string }) {
  const router = useRouter();
  const [progress, setProgress] = useState(0);
  const [message, setMessage] = useState(initialStatus === "queued" ? "Waiting for worker..." : "Scanning...");
  const [stage, setStage] = useState("init");
  const [showLog, setShowLog] = useState(true);
  const [copied, setCopied] = useState(false);
  const [elapsed, setElapsed] = useState(0);
  const [logs, setLogs] = useState<LogEntry[]>([
    {
      ts: "--:--:--",
      stage: "init",
      message: initialStatus === "queued" ? "Queued — waiting for worker to start..." : "Attached to live scan stream",
      progress: 0,
    },
  ]);
  // Hosting cuts long connections, so a dropped stream reconnects a limited number of times.
  const [attempt, setAttempt] = useState(0);
  const [lost, setLost] = useState(false);
  const endRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    const start = Date.now();
    const timer = setInterval(() => setElapsed(Math.floor((Date.now() - start) / 1000)), 1000);
    return () => clearInterval(timer);
  }, []);

  useEffect(() => {
    endRef.current?.scrollIntoView({ behavior: "smooth", block: "nearest" });
  }, [logs.length, showLog]);

  useEffect(() => {
    let es: EventSource | null = null;
    let retry: ReturnType<typeof setTimeout> | undefined;
    try {
      es = new EventSource(`/api/scans/${scanId}/stream`);
      es.onmessage = (ev) => {
        try {
          const p = JSON.parse(ev.data) as {
            status: string;
            stage?: string;
            message: string;
            progress: number;
            updatedAt?: number;
          };
          const nextStage = p.stage || "scan";
          const nextMsg = p.message || "Scanning...";
          setProgress(p.progress);
          setMessage(nextMsg);
          setStage(nextStage);
          setLogs((prev) => {
            const last = prev[prev.length - 1];
            if (last && last.message === nextMsg && last.stage === nextStage && last.progress === p.progress) {
              return prev;
            }
            const next = [
              ...prev,
              {
                ts: fmtTime(p.updatedAt || Date.now()),
                stage: nextStage,
                message: nextMsg,
                progress: p.progress,
              },
            ];
            return next.length > 150 ? next.slice(next.length - 150) : next;
          });

          if (p.status === "completed" || p.status === "failed") {
            es?.close();
            router.refresh();
          }
        } catch {
          // ignore malformed
        }
      };
      es.onerror = () => {
        es?.close();
        if (attempt >= 20) {
          setLost(true);
          return;
        }
        retry = setTimeout(() => {
          router.refresh();
          setAttempt(attempt + 1);
        }, 3000);
      };
    } catch {
      // ignore
    }
    return () => {
      es?.close();
      clearTimeout(retry);
    };
  }, [scanId, router, attempt]);

  function copyLog() {
    const text = logs
      .map((l) => `[${l.ts}] [${l.stage.toUpperCase()}] (${l.progress}%) ${l.message}`)
      .join("\n");
    navigator.clipboard?.writeText(text).then(() => {
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    }).catch(() => {});
  }

  return (
    <div className="panel mx-auto my-8 max-w-2xl space-y-5 p-6 animate-fade-up">
      <div className="text-center space-y-4">
        <div className="relative mx-auto h-20 w-20">
          <div
            className="absolute inset-0 rounded-full"
            style={{
              background: "conic-gradient(from 0deg, rgba(34,211,238,0.5), transparent 35%)",
              animation: "radar 2s linear infinite",
              maskImage: "radial-gradient(circle, #000 55%, transparent 70%)",
              WebkitMaskImage: "radial-gradient(circle, #000 55%, transparent 70%)",
            }}
          />
          <div className="absolute left-1/2 top-1/2 h-2.5 w-2.5 -translate-x-1/2 -translate-y-1/2 rounded-full bg-brand shadow-[0_0_12px_#22d3ee]" />
        </div>

        <div className="space-y-1">
          <h3 className="text-base font-semibold">Scan in progress</h3>
          {lost && <p className="text-xs text-warning">Lost contact with this scan. Reload the page to check it again.</p>}
          <p className="font-mono text-xs text-muted">
            <span className={STAGE_COLOR[stage] || "text-brand"}>[{stage}]</span> {message}
          </p>
        </div>

        <div className="mx-auto max-w-sm">
          <div className="mb-1 flex justify-between text-[0.65rem] text-muted">
            <span>Progress · {elapsed}s elapsed</span>
            <span className="font-mono text-brand">{progress}%</span>
          </div>
          <div className="h-1.5 overflow-hidden rounded-full bg-white/[0.05]">
            <div
              className="h-full rounded-full bg-gradient-to-r from-brand to-accent transition-all duration-500"
              style={{ width: `${progress}%` }}
            />
          </div>
        </div>
      </div>

      {/* Collapsible live technical probe log */}
      <div className="rounded-lg border border-line bg-black/30">
        <div className="flex items-center justify-between border-b border-line/60 px-3 py-2">
          <button
            type="button"
            onClick={() => setShowLog((v) => !v)}
            className="flex items-center gap-2 text-xs font-medium text-ink hover:text-brand"
          >
            <span>{showLog ? "▾" : "▸"}</span>
            <span>Live probe log</span>
            <span className="rounded bg-white/[0.06] px-1.5 py-0.5 font-mono text-[0.65rem] text-muted">
              {logs.length} events
            </span>
          </button>
          {showLog && (
            <button
              type="button"
              onClick={copyLog}
              className="text-[0.65rem] text-muted hover:text-brand"
            >
              {copied ? "Copied!" : "Copy log"}
            </button>
          )}
        </div>
        {showLog && (
          <div className="max-h-56 overflow-y-auto p-3 font-mono text-[0.7rem] leading-relaxed">
            {logs.map((l, i) => (
              <div key={i} className="flex gap-2">
                <span className="shrink-0 text-muted/70">{l.ts}</span>
                <span className={`shrink-0 w-24 uppercase ${STAGE_COLOR[l.stage] || "text-brand"}`}>
                  [{l.stage}]
                </span>
                <span className="text-ink/90 break-words">{l.message}</span>
              </div>
            ))}
            <div ref={endRef} />
          </div>
        )}
      </div>
    </div>
  );
}
