"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";
import Link from "next/link";

export function ScanRowActions({ id, target, scanTypes }: { id: string; target: string; scanTypes: string[] }) {
  const router = useRouter();
  const [busy, setBusy] = useState(false);

  async function remove() {
    if (!confirm(`Delete scan for ${target}? This cannot be undone.`)) return;
    setBusy(true);
    try {
      const res = await fetch(`/api/scans/${id}`, { method: "DELETE" });
      if (res.ok) router.refresh();
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="flex items-center justify-end gap-1.5">
      <Link
        href={`/dashboard/scans/new?target=${encodeURIComponent(target)}&types=${encodeURIComponent(scanTypes.join(","))}`}
        className="whitespace-nowrap rounded-md border border-line px-2 py-1 text-[0.7rem] text-muted transition hover:border-brand/50 hover:text-brand"
        title="Re-run scan"
      >
        Re-run
      </Link>
      <button
        type="button"
        disabled={busy}
        onClick={remove}
        className="whitespace-nowrap rounded-md border border-line px-2 py-1 text-[0.7rem] text-muted transition hover:border-danger/50 hover:text-danger disabled:opacity-50"
        title="Delete scan"
      >
        {busy ? "…" : "Delete"}
      </button>
    </div>
  );
}
