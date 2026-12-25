import type { Confidence, Proof } from "@/lib/types";

const CONFIDENCE: Record<Confidence, { label: string; className: string; hint: string }> = {
  confirmed: { label: "Confirmed", className: "border-success/40 text-success", hint: "The response itself proves it" },
  firm: { label: "Firm", className: "border-brand/40 text-brand", hint: "A strong signature matched; impact was not tested" },
  tentative: { label: "Tentative", className: "border-line text-muted", hint: "Inferred, needs manual checking" },
};

/** Scans stored before confidence existed render nothing. */
export function ConfidenceBadge({ confidence }: { confidence?: Confidence }) {
  if (!confidence) return null;
  const c = CONFIDENCE[confidence];
  return (
    <span title={c.hint} className={`rounded border px-1.5 py-0.5 text-[0.65rem] font-medium ${c.className}`}>
      {c.label}
    </span>
  );
}

/** A check that did not run is not a pass, so say so next to the score. */
export function IncompleteChecks({ errors }: { errors: string[] }) {
  if (!errors.length) return null;
  return (
    <div role="status" className="rounded-lg border border-warning/30 bg-warning/5 p-3 text-xs">
      <div className="font-semibold text-warning">Some checks could not be completed. The score does not cover them.</div>
      <ul className="mt-1 space-y-0.5 text-muted">{errors.map((e) => <li key={e}>• {e}</li>)}</ul>
    </div>
  );
}

export function ProofBlock({ proof }: { proof: Proof }) {
  const row = (label: string, value?: string) =>
    value && (
      <div className="flex gap-2">
        <dt className="w-20 shrink-0 text-muted">{label}</dt>
        <dd className="min-w-0 break-all font-mono text-[0.7rem]">{value}</dd>
      </div>
    );
  return (
    <dl className="space-y-1 rounded-md border border-line bg-black/20 p-2 text-xs">
      {row("Request", proof.request)}
      {row("Response", proof.response)}
      {!!proof.checks?.length && (
        <div className="flex gap-2">
          <dt className="w-20 shrink-0 text-muted">Checks</dt>
          <dd className="min-w-0">
            <ul>{proof.checks.map((c) => <li key={c}>• {c}</li>)}</ul>
          </dd>
        </div>
      )}
      {row("Captured", proof.capturedAt && `${proof.capturedAt.slice(0, 19).replace("T", " ")} UTC`)}
      {row("SHA-256", proof.sha256)}
      {row("Reproduce", proof.reproduce)}
      {row("Expected", proof.expect)}
      {proof.headers && (
        <details>
          <summary className="cursor-pointer text-muted">Raw response headers</summary>
          <pre className="mt-1 overflow-x-auto whitespace-pre-wrap break-all rounded bg-black/30 p-2 font-mono text-[0.7rem]">{proof.headers}</pre>
        </details>
      )}
    </dl>
  );
}
