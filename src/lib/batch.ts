// ============================================================================
// batch.ts — Several targets in one go, scanned strictly one after another.
// Runs in the browser: a single server call may not outlive one scan.
// ============================================================================
import { parseTarget } from "./validation";

export const MAX_BATCH = 20;

/** Splits "a.com, b.com" (commas, semicolons, spaces or lines) into clean, unique targets. */
export function splitTargets(raw: string): { targets: string[]; invalid: string[] } {
  const targets = new Set<string>();
  const invalid: string[] = [];
  for (const part of raw.split(/[\s,;]+/).filter(Boolean)) {
    const parsed = parseTarget(part);
    if (parsed.ok && parsed.target) targets.add(parsed.target.value.toLowerCase());
    else invalid.push(part);
  }
  return { targets: [...targets], invalid };
}

export interface BatchItem {
  target: string;
  status: "waiting" | "running" | "completed" | "failed" | "skipped";
  scanId?: string;
  message?: string;
  progress?: number;
  score?: number | null;
  grade?: string | null;
  findings?: number;
}

type Update = (patch: Partial<BatchItem>) => void;

/** One failing target never stops the rest. `shouldStop` is asked before each target. */
export async function runBatch(
  targets: string[],
  scanOne: (target: string, update: Update) => Promise<Partial<BatchItem>>,
  onUpdate: (index: number, patch: Partial<BatchItem>) => void,
  shouldStop: () => boolean,
): Promise<void> {
  for (const [i, target] of targets.entries()) {
    if (shouldStop()) {
      onUpdate(i, { status: "skipped" });
      continue;
    }
    onUpdate(i, { status: "running" });
    try {
      onUpdate(i, { status: "completed", ...(await scanOne(target, (patch) => onUpdate(i, patch))) });
    } catch (err) {
      onUpdate(i, { status: "failed", message: err instanceof Error ? err.message : "Scan failed." });
    }
  }
}
