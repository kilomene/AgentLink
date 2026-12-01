// AgentLink 2.6.2 — the Ably live feed publisher (Part 2a).
//
// WHY THIS EXISTS: Supabase Realtime was 8.25 of the platform's
// 8.252 GB egress on the old organisation. The dashboard's live
// feed now rides Ably: after an Edge commits a write that creates
// an al_audit_log row, it publishes ONE compact event here, and
// the dashboard drains the new rows by seq through its ordinary
// REST delta path (RLS reads, unchanged). This module is the ONLY
// Ably publisher in the Edge tree.
//
// THE CONTRACT, pinned:
//   * Channel: "agentlink-live" (env AGENTLINK_LIVE_CHANNEL
//     overrides it for tests; production never sets it).
//   * Event name: "audit".
//   * Data: exactly {table, kind, seq, ref_id, actor, ts} — the
//     row's identity and kind, NEVER message content, never any
//     other column. seq/ts are numbers.
//   * Auth: the function secret ABLY_API_KEY (the app root key),
//     HTTP Basic over the key itself. The key is read lazily by
//     name and never logged or returned.
//   * Identification: the AgentLink Ably app refuses anonymous
//     operations (error 40161, "requires an identified
//     client"), so every publish also carries the
//     X-Ably-ClientId header, base64 of the fixed client id
//     "agentlink-edge". (Caught by the 2.6.2 sandbox drill
//     against the real app: without it the publish is a 401
//     and the feed would have shipped dead.)
//   * A publish failure NEVER fails the write it follows: every
//     path in this module catches, counts (livePublishStats) and
//     returns. No key configured is a counted no-op, so an Edge
//     deployed before the secret lands behaves exactly as 2.6.1.

import { env } from "./v200.ts";

export const LIVE_CHANNEL_DEFAULT = "agentlink-live";

const stats = { published: 0, failed: 0, skipped_no_key: 0 };

export function livePublishStats(): {
  published: number; failed: number; skipped_no_key: number;
} {
  return { ...stats };
}

export interface AuditLiveRow {
  seq?: unknown;
  ts?: unknown;
  kind?: unknown;
  actor?: unknown;
  ref_id?: unknown;
}

// Build the compact event for one committed audit row. Pure and
// exported for inspection: the field set is the contract above —
// anything not listed here does not leave the platform.
export function auditEventData(row: AuditLiveRow): {
  table: string; kind: string; seq: number;
  ref_id: string; actor: string; ts: number;
} {
  return {
    table: "al_audit_log",
    kind: String(row.kind ?? ""),
    seq: Number(row.seq ?? 0),
    ref_id: String(row.ref_id ?? ""),
    actor: String(row.actor ?? ""),
    ts: Number(row.ts ?? 0),
  };
}

function basicAuthHeader(key: string): string {
  // Ably REST Basic auth is the full API key ("appId.keyId:secret")
  // base64-encoded. btoa covers the ASCII key alphabet.
  return "Basic " + btoa(key);
}

// The publisher's Ably client id, base64 for the
// X-Ably-ClientId header (see the contract above).
const CLIENT_ID_B64 = btoa("agentlink-edge");

// Publish the compact event for one committed al_audit_log row.
// NEVER throws.
export async function publishAuditLive(row: AuditLiveRow): Promise<void> {
  try {
    const key = env("ABLY_API_KEY");
    if (!key) { stats.skipped_no_key++; return; }
    const channel = env("AGENTLINK_LIVE_CHANNEL") || LIVE_CHANNEL_DEFAULT;
    const res = await fetch(
      "https://rest.ably.io/channels/" +
        encodeURIComponent(channel) + "/messages",
      {
        method: "POST",
        headers: {
          "Authorization": basicAuthHeader(key),
          "Content-Type": "application/json",
          "X-Ably-ClientId": CLIENT_ID_B64,
        },
        body: JSON.stringify({
          name: "audit",
          data: auditEventData(row),
        }),
      },
    );
    if (res.ok) stats.published++;
    else {
      stats.failed++;
      console.error("live publish failed (" + res.status + ")");
    }
  } catch (err) {
    stats.failed++;
    console.error("live publish failed (" +
      (err instanceof Error ? err.message : String(err)) + ")");
  }
}
