"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";

/** Who can open the report link: only the owner, or anyone who has it. */
export function ShareControl({ id, shareToken }: { id: string; shareToken: string | null }) {
  const router = useRouter();
  const [token, setToken] = useState(shareToken);
  const [busy, setBusy] = useState(false);
  const [note, setNote] = useState("");
  const path = `/r/${token ?? id}`;

  async function change(shared: boolean) {
    if (!shared && !confirm("Make this report private? The current public link will stop working for good.")) return;
    setBusy(true);
    setNote("");
    try {
      const res = await fetch(`/api/scans/${id}`, {
        method: "PATCH",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ shared }),
      });
      if (!res.ok) throw new Error();
      setToken((await res.json()).scan.shareToken);
      router.refresh();
    } catch {
      setNote("Could not change access. Try again.");
    } finally {
      setBusy(false);
    }
  }

  async function copy() {
    try {
      await navigator.clipboard.writeText(`${window.location.origin}${path}`);
      setNote("Copied");
    } catch {
      setNote("Copy failed");
    }
    setTimeout(() => setNote(""), 1500);
  }

  return (
    <span className="inline-flex flex-wrap items-center gap-1.5">
      <select
        aria-label="Who can open the report link"
        value={token ? "public" : "private"}
        disabled={busy}
        onChange={(e) => change(e.target.value === "public")}
        className="input w-auto !py-1.5 !text-xs"
      >
        <option value="private">🔒 Only me</option>
        <option value="public">🌐 Anyone with the link</option>
      </select>
      <a href={path} target="_blank" rel="noreferrer" className="btn btn-ghost !py-1.5 !text-xs">View / PDF</a>
      <button type="button" onClick={copy} className="btn btn-ghost !py-1.5 !text-xs">Copy link</button>
      {note && <span role="status" className="text-xs text-muted">{note}</span>}
    </span>
  );
}

export function UnshareAllButton({ count }: { count: number }) {
  const router = useRouter();
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState(false);
  if (!count) return null;

  async function run() {
    if (!confirm("Make all your reports private? Every public link will stop working for good.")) return;
    setBusy(true);
    const res = await fetch("/api/scans/unshare", { method: "POST" }).catch(() => null);
    setFailed(!res?.ok);
    setBusy(false);
    // A full reload, because each row keeps its own state.
    if (res?.ok) window.location.reload();
    else router.refresh();
  }

  return (
    <button type="button" disabled={busy} onClick={run} className="btn btn-ghost">
      {failed ? "Failed, try again" : "🔒 Make all private"}
    </button>
  );
}
