// AgentLink 2.6.2 — the Axiom log shipper for Edge functions
// (Part 3). Supabase's log ingestion meter (3.011 of 1 GB on the
// old organisation) is fed by platform logging; the platform's
// OWN operational record now ships straight to Axiom at the
// source and never leans on Supabase Logs.
//
// THE CONTRACT, pinned:
//   * Events are structured objects: {_time (ISO), service,
//     level, event, ...fields}. Callers pass field values that
//     are safe to keep: NEVER credential material, never message
//     content, never keys or tokens (the audit-row event carries
//     identity fields only, the same set the Ably event carries).
//   * Destination: the function secrets AXIOM_INGEST_URL (the
//     dataset ingest endpoint) and AXIOM_INGEST_TOKEN (the
//     dataset-scoped ingest token), read lazily by name, never
//     logged or returned. No token or no URL configured is a
//     counted no-op.
//   * Fire and forget: events batch in the isolate (flush at 20
//     or on flushLogs()); the POST is registered with
//     EdgeRuntime.waitUntil when the runtime offers it and is
//     otherwise simply started. Every failure is swallowed and
//     counted (logShipStats). shipLog NEVER throws and NEVER
//     blocks the request path on the network.

import { env } from "./v200.ts";

const BATCH_MAX = 20;

interface LogEvent {
  _time: string;
  service: string;
  level: string;
  event: string;
  [key: string]: unknown;
}

let batch: LogEvent[] = [];
const stats = { shipped: 0, failed: 0, skipped_no_config: 0, dropped: 0 };

export function logShipStats(): {
  shipped: number; failed: number;
  skipped_no_config: number; dropped: number;
} {
  return { ...stats };
}

function waitUntil(p: Promise<unknown>): void {
  try {
    const rt = (globalThis as unknown as {
      EdgeRuntime?: { waitUntil(x: Promise<unknown>): void };
    }).EdgeRuntime;
    if (rt && typeof rt.waitUntil === "function") rt.waitUntil(p);
  } catch { /* the promise still runs; nothing here may throw */ }
}

// Send one batch now. NEVER throws.
export async function flushLogs(): Promise<void> {
  if (!batch.length) return;
  const events = batch;
  batch = [];
  try {
    const url = env("AXIOM_INGEST_URL");
    const token = env("AXIOM_INGEST_TOKEN");
    if (!url || !token) { stats.skipped_no_config += events.length; return; }
    const res = await fetch(url, {
      method: "POST",
      headers: {
        "Authorization": "Bearer " + token,
        "Content-Type": "application/json",
      },
      body: JSON.stringify(events),
    });
    if (res.ok) stats.shipped += events.length;
    else {
      stats.failed += events.length;
      console.error("log ship failed (" + res.status + ")");
    }
  } catch (err) {
    stats.failed += events.length;
    console.error("log ship failed (" +
      (err instanceof Error ? err.message : String(err)) + ")");
  }
}

// Queue one structured operational event. NEVER throws, NEVER
// awaits the network on the caller's path.
export function shipLog(
  service: string,
  level: string,
  event: string,
  fields: Record<string, unknown> = {},
): void {
  try {
    batch.push({
      _time: new Date().toISOString(),
      service, level, event, ...fields,
    });
    if (batch.length >= BATCH_MAX) waitUntil(flushLogs());
  } catch { stats.dropped++; }
}
