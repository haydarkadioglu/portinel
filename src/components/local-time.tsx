"use client";

import { useSyncExternalStore } from "react";
import { formatDateTime } from "@/lib/utils";

const subscribe = () => () => {};

/**
 * A date and time in the reader's own time zone. The server does not know that
 * zone, so it renders UTC (and says so) until the page is live in the browser.
 */
export function LocalTime({ value }: { value: string | Date }) {
  const iso = typeof value === "string" ? value : value.toISOString();
  return useSyncExternalStore(
    subscribe,
    () => formatDateTime(iso),
    () => `${formatDateTime(iso, "UTC")} UTC`,
  );
}
