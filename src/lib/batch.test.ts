import assert from "node:assert/strict";
import { test } from "node:test";
import { runBatch, splitTargets, type BatchItem } from "./batch";

test("targets are split, cleaned and de-duplicated, bad ones reported", () => {
  const r = splitTargets("a.example.com, https://B.example.com/x\n8.8.8.8;a.example.com,, not_a_host 127.0.0.1");
  assert.deepEqual(r.targets, ["a.example.com", "b.example.com", "8.8.8.8"]);
  assert.deepEqual(r.invalid, ["not_a_host", "127.0.0.1"]);
});

test("scans run one at a time, in order, and a failure does not stop the rest", async () => {
  const items: BatchItem[] = ["a", "b", "c"].map((target) => ({ target, status: "waiting" }));
  const order: string[] = [];
  let active = 0;
  await runBatch(
    ["a", "b", "c"],
    async (t) => {
      assert.equal(++active, 1);
      order.push(t);
      await new Promise((r) => setTimeout(r, 5));
      active--;
      if (t === "b") throw new Error("down");
      return { score: 90 };
    },
    (i, patch) => Object.assign(items[i], patch),
    () => false,
  );
  assert.deepEqual(order, ["a", "b", "c"]);
  assert.deepEqual(items.map((i) => i.status), ["completed", "failed", "completed"]);
  assert.equal(items[1].message, "down");
});

test("stopping lets the current scan finish and skips the rest", async () => {
  const status: string[] = [];
  let stop = false;
  await runBatch(["a", "b", "c"], async () => { stop = true; return {}; }, (i, p) => { if (p.status) status[i] = p.status; }, () => stop);
  assert.deepEqual(status, ["completed", "skipped", "skipped"]);
});
