// AgentLink 2.6.2 — provider panel data Edge (Part 5).
//
// The dashboard's provider panel (a separate workstream) reads
// its data here: for every provider in the split — the new
// Supabase (database only), Firebase, Ably, Axiom — the static
// plan facts (role, plan, egress limit, log ingestion limit,
// storage limit, binding caps) plus live usage WHERE AN HONEST
// SOURCE EXISTS:
//
//   * Supabase: the database size, from the al_provider_db_size()
//     SQL function (migration-v218). If the function is absent
//     the usage is null with the reason, never a guess.
//   * Ably: the current month's message counts and bandwidth
//     from the Ably stats API, read server side with an
//     identified token minted from the ABLY_API_KEY function
//     secret for this call only. Any failure: null + note.
//   * Firebase: usage null. Spark exposes no honest usage API
//     for RTDB; the note says to read the Firebase console.
//   * Axiom: the current month's log event count from the
//     Axiom query API: status.rowsMatched of an APL scan of
//     the agentlink dataset over the month window, read
//     server side with the AXIOM_API_TOKEN function secret
//     (a read only token with query access). The API exposes
//     no honest byte total, so the figure is an event count,
//     never bytes. Any failure: null + note.
//   * Supabase logs: the current month's log event count
//     from the project's own analytics log store, read
//     server side with the MGMT_ACCESS_TOKEN function
//     secret (the operator access token; the platform
//     reserves the SUPABASE_ prefix, so the secret cannot
//     carry the token's own name) via the Management
//     API logs endpoint, summed over 24 hour windows. The
//     figure is an event count from the project log store,
//     never a billing egress or ingestion byte figure: no
//     server side feed for those exists. Any failure: the
//     field is null and the card carries the console note.
//     The access token expires (2026-12-08 for the current
//     one); when it lapses this leg falls back to the note
//     until the token is renewed.
//
// Nulls are honest absences — the panel renders them "console
// only". NO number in this file's responses is ever invented:
// limits are the vendors' published free-plan facts (verified
// in the 2026-11-30 split research), usage comes only from the
// calls above.
//
// Auth: operator only, exactly the agentlink-support contract —
// Authorization: Bearer <dashboard device token>, checked as
// sha256(token) against al_dashboard_sessions with expiry.
// Deploy: supabase functions deploy agentlink-providers
// --no-verify-jwt (the device token is not a Supabase JWT; the
// function authenticates it itself, like agentlink-support).

import { createClient } from "https://esm.sh/@supabase/supabase-js@2";
import {
  env,
  errorResponse,
  jsonResponse,
  methodGuard,
  sha256Hex,
} from "../_shared/v200.ts";

const supabase = createClient(
  Deno.env.get("SUPABASE_URL")!,
  Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!,
);

const nowSec = () => Math.floor(Date.now() / 1000);

// Per leg deadlines (walk fixes, 2026-12-03): the first build
// awaited every leg's fetches with NO timeout, in sequence.
// The Supabase log leg sums per day analytics queries against
// a large log store; when one of those queries crawled, the
// whole response crawled with it, the gateway gave up on the
// invocation (the dashboard's intermittent 502), the next
// call started cold and slow again, and a fetch that never
// settled left the Overview usage card on its loading line
// for an entire session. Every fetch below now carries its
// own abort deadline, the log windows run in parallel, the
// legs run concurrently, and each leg is wrapped in a hard
// deadline that degrades THAT leg to its honest null (the
// console note) instead of sinking or stalling the payload.
// Only a failure of the whole handler may fail the response.
const FETCH_TIMEOUT_MS = 8000;
const LEG_DEADLINE_MS = 20000;

function fetchSignal(ms: number): AbortSignal {
  const ctl = new AbortController();
  setTimeout(() => ctl.abort(), ms);
  return ctl.signal;
}

async function withDeadline<T>(
  p: Promise<T>, ms: number, fallback: T,
): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeout = new Promise<T>((resolve) => {
    timer = setTimeout(() => resolve(fallback), ms);
  });
  try {
    return await Promise.race([p, timeout]);
  } catch {
    return fallback;
  } finally {
    if (timer) clearTimeout(timer);
  }
}

async function operatorAuthed(req: Request): Promise<boolean> {
  const token = (req.headers.get("authorization") ?? "").replace(
    /^Bearer\s+/i, "");
  if (!token) return false;
  const { data } = await supabase
    .from("al_dashboard_sessions")
    .select("expires_at")
    .eq("token_hash", await sha256Hex(token))
    .limit(1);
  return Boolean(data?.length) &&
    (data![0].expires_at as number) > nowSec();
}

interface ProviderFacts {
  id: string;
  name: string;
  role: string;
  plan: string;
  egress_limit: string | null;
  log_ingest_limit: string | null;
  storage_limit: string | null;
  binding_caps: string[];
  usage: Record<string, unknown> | null;
  usage_note: string;
}

const FACTS: ProviderFacts[] = [
  {
    id: "supabase",
    name: "Supabase (new project)",
    role: "database only: the record layer",
    plan: "Free",
    egress_limit:
      "5 GB/mo platform meter; by design only database traffic counts against it",
    log_ingest_limit:
      "1 GB/mo platform meter; by design no platform logs are relied on (logs ship to Axiom at the source)",
    storage_limit: "500 MB database",
    binding_caps: ["database size 500 MB"],
    usage: null,
    usage_note: "",
  },
  {
    id: "firebase",
    name: "Firebase",
    role: "live layer: presence, liveness, message transit, doorbell, directory working copy; shares egress and log work by added functionality",
    plan: "Spark (free)",
    egress_limit: "10 GiB/mo RTDB downloads",
    log_ingest_limit: "no separate log meter on Spark",
    storage_limit: "1 GB RTDB stored",
    binding_caps: ["100 simultaneous connections"],
    usage: null,
    usage_note: "no honest usage API on Spark; read the Firebase console",
  },
  {
    id: "ably",
    name: "Ably",
    role: "realtime fan out: the dashboard live feed",
    plan: "Free",
    egress_limit: "28.6 GiB/mo message bandwidth",
    log_ingest_limit: null,
    storage_limit: null,
    binding_caps: [
      "6M delivered messages/mo",
      "500 monthly active users",
      "500 concurrent connections",
      "500 channels",
    ],
    usage: null,
    usage_note: "read the Ably console",
  },
  {
    id: "axiom",
    name: "Axiom",
    role: "log ingestion: Edge and client operational logs",
    plan: "Personal (free)",
    egress_limit: null,
    log_ingest_limit: "500 GB/mo ingest",
    storage_limit: "25 GB stored, 30 day retention",
    binding_caps: ["500 GB/mo ingest is also the hard maximum"],
    usage: null,
    usage_note: "live log event count unavailable; read the Axiom console",
  },
];

// Mints an Ably token from a SIGNED token request: the mac is
// HMAC SHA256 (base64) over the canonical newline joined field
// string, per the Ably token request spec. An unsigned request
// body is rejected by Ably (40001), so the signature is
// mandatory. Returns null on ANY failure.
async function ablyToken(key: string): Promise<string | null> {
  const sep = key.indexOf(":");
  if (sep < 0) return null;
  const keyName = key.slice(0, sep);
  const keySecret = key.slice(sep + 1);
  const ttl = 300000;
  const capability = '{"*":["*"]}';
  const clientId = "agentlink-providers";
  const timestamp = Date.now();
  const nonceBytes = new Uint8Array(12);
  crypto.getRandomValues(nonceBytes);
  const nonce = Array.from(nonceBytes)
    .map((b) => b.toString(16).padStart(2, "0")).join("");
  const canonical = [
    keyName, String(ttl), capability, clientId,
    String(timestamp), nonce, "",
  ].join("\n");
  const enc = new TextEncoder();
  const cryptoKey = await crypto.subtle.importKey(
    "raw", enc.encode(keySecret),
    { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const sig = await crypto.subtle.sign(
    "HMAC", cryptoKey, enc.encode(canonical));
  let bin = "";
  for (const b of new Uint8Array(sig)) {
    bin += String.fromCharCode(b);
  }
  const mac = btoa(bin);
  const res = await fetch(
    "https://rest.ably.io/keys/" + encodeURIComponent(keyName) +
      "/requestToken",
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        keyName, ttl, capability, clientId, timestamp, nonce,
        mac,
      }),
      signal: fetchSignal(FETCH_TIMEOUT_MS),
    },
  );
  if (!res.ok) return null;
  const details = await res.json();
  const token = String(details.token ?? "");
  return token || null;
}

// Current-month Ably usage via an identified token. Returns
// null on ANY failure (the caller keeps the console note).
async function ablyUsage(): Promise<Record<string, unknown> | null> {
  try {
    const key = env("ABLY_API_KEY");
    if (!key) return null;
    const token = await ablyToken(key);
    if (!token) return null;
    const now = new Date();
    const start = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), 1);
    const statsRes = await fetch(
      "https://rest.ably.io/stats?unit=month&start=" + start +
        "&end=" + now.getTime(),
      { headers: { "Authorization": "Bearer " + token },
        signal: fetchSignal(FETCH_TIMEOUT_MS) },
    );
    if (!statsRes.ok) return null;
    const intervals = await statsRes.json();
    let messagesIn = 0, messagesOut = 0, bytesOut = 0, seen = false;
    for (const iv of Array.isArray(intervals) ? intervals : []) {
      const inbound = iv?.inbound?.all?.messages;
      const outbound = iv?.outbound?.all?.messages;
      if (inbound) { messagesIn += Number(inbound.count ?? 0); seen = true; }
      if (outbound) {
        messagesOut += Number(outbound.count ?? 0);
        bytesOut += Number(outbound.data ?? 0);
        seen = true;
      }
    }
    if (!seen) return null;
    return {
      month: now.toISOString().slice(0, 7),
      messages_in: messagesIn,
      messages_out: messagesOut,
      bandwidth_out_bytes: bytesOut,
    };
  } catch {
    return null;
  }
}

// Current-month Axiom log event count via the query API.
// The figure is the server computed status.rowsMatched of an
// APL scan over the month window; it was verified against
// narrow and empty windows before being wired in (a one hour
// slice returned exactly the events inside it, an empty
// window returned zero). A partial result is refused rather
// than understated. Returns null on ANY failure (the caller
// keeps the console note).
async function axiomUsage(): Promise<Record<string, unknown> | null> {
  try {
    const token = env("AXIOM_API_TOKEN");
    if (!token) return null;
    const now = new Date();
    const start = new Date(Date.UTC(
      now.getUTCFullYear(), now.getUTCMonth(), 1));
    const iso = (d: Date) => d.toISOString().replace(/\.\d{3}Z$/, "Z");
    const res = await fetch(
      "https://api.axiom.co/v1/datasets/agentlink/query",
      {
        method: "POST",
        headers: {
          "Authorization": "Bearer " + token,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          apl: "['agentlink']",
          startTime: iso(start),
          endTime: iso(now),
        }),
        signal: fetchSignal(FETCH_TIMEOUT_MS),
      },
    );
    if (!res.ok) return null;
    const body = await res.json();
    const status = body?.status;
    if (!status || status.isPartial) return null;
    const matched = Number(status.rowsMatched);
    if (!Number.isFinite(matched) || matched < 0) return null;
    return {
      month: now.toISOString().slice(0, 7),
      events_month: matched,
    };
  } catch {
    return null;
  }
}

// Current-month Supabase log event count from the project's
// own analytics log store: GET the Management API logs
// endpoint (ClickHouse dialect, the unified "logs" table)
// with a count() query per window. The endpoint serves at
// most 24 hours per call (iso_timestamp_start/end), so the
// month is the sum of its 24 hour windows from the first of
// the month UTC. A response carrying an error field, a
// non-OK status, or a malformed count refuses the whole leg
// rather than understating the month. Returns null on ANY
// failure (the caller sets the console note).
//
// THROTTLE REALITY (measured 2026-12-03): the Management API
// throttles this endpoint (429 ThrottlerException) under the
// dashboard's own refresh cadence, so every providers call was
// three analytics queries, and two dashboard surfaces refresh
// every 30 seconds. That throttling, not the data, is what
// made this leg flap between a real count and the console
// note in the owner's walk. The leg therefore caches its
// measured count for ten minutes (the count is a true month
// count as measured at that moment; the figure only ever
// grows within the month), retries a throttled window once
// after a short pause, and, when a fresh compute fails,
// serves the cached count while it is under thirty minutes
// old rather than flapping to the note.
//
// DURABLE CACHE (walk fixes, migration v219): the module
// cache dies with the isolate, so a cold isolate repaid the
// full compute, and with its throttle retries the payload took
// ~18 s on the owner's first click (both walk exercises
// measured it). The measured count now also persists in
// al_provider_log_cache (service role only), so ANY isolate
// serves the last measured count in one fast read; past the
// ten minute freshness bound the count is served with its
// age labeled in the payload (log_events_measured) while a
// background refresh recomputes and persists it. The inline
// compute remains only for a month with no persisted count
// yet, or a persisted count past its thirty minute stale
// bound whose refresh failed.
let logCache: { total: number; month: string; at: number } | null = null;
const LOG_CACHE_TTL_MS = 10 * 60 * 1000;
const LOG_CACHE_STALE_MS = 30 * 60 * 1000;

async function readPersistedLog(monthKey: string): Promise<
  { total: number; at: number } | null> {
  try {
    const { data } = await supabase
      .from("al_provider_log_cache")
      .select("total, computed_at")
      .eq("month", monthKey)
      .limit(1);
    if (data?.length) {
      const total = Number(data[0].total);
      const at = Number(data[0].computed_at) * 1000;
      if (Number.isFinite(total) && Number.isFinite(at)) {
        return { total, at };
      }
    }
  } catch {
    // the cache is an optimisation; its absence is not an error
  }
  return null;
}

async function persistLog(monthKey: string, total: number) {
  try {
    await supabase.from("al_provider_log_cache").upsert({
      month: monthKey,
      total,
      computed_at: Math.floor(Date.now() / 1000),
    });
  } catch {
    // same: a failed persist only costs the next cold isolate
  }
}

// One full measure of the month: the per window counts in
// parallel, each with its own abort deadline and one bounded
// 429 retry. Returns null when any window refuses, so a
// partial sum is never served as the month.
async function computeLogMonth(
  token: string, ref: string, now: Date,
): Promise<number | null> {
  const monthStart = Date.UTC(
    now.getUTCFullYear(), now.getUTCMonth(), 1);
  const endMs = now.getTime();
  const iso = (ms: number) =>
    new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");
  const windows: Array<[number, number]> = [];
  for (let w = monthStart; w < endMs; w += 86400000) {
    windows.push([w, Math.min(w + 86400000, endMs)]);
  }
  const counts = await Promise.all(windows.map(async ([w, wEnd]) => {
    const params = new URLSearchParams({
      sql: "select count() as c from logs",
      iso_timestamp_start: iso(w),
      iso_timestamp_end: iso(wEnd),
    });
    const url = "https://api.supabase.com/v1/projects/" + ref +
      "/analytics/endpoints/logs?" + params.toString();
    // One bounded retry on a 429 only: the throttler, not
    // the data, is what failed.
    for (let attempt = 0; attempt < 2; attempt++) {
      const res = await fetch(url, {
        headers: { "Authorization": "Bearer " + token },
        signal: fetchSignal(FETCH_TIMEOUT_MS),
      });
      if (res.status === 429 && attempt === 0) {
        await new Promise((r) => setTimeout(r, 1500));
        continue;
      }
      if (!res.ok) return null;
      const body = await res.json();
      if (body?.error) return null;
      const c = Number(body?.result?.[0]?.c);
      if (!Number.isFinite(c) || c < 0) return null;
      return c;
    }
    return null;
  }));
  if (counts.some((c) => c === null)) return null;
  return counts.reduce((a: number, c) => a + (c ?? 0), 0);
}

let logRefreshInFlight = false;
function refreshLogMonth(monthKey: string, token: string, ref: string) {
  if (logRefreshInFlight) return;
  logRefreshInFlight = true;
  const p = (async () => {
    try {
      const total = await computeLogMonth(token, ref, new Date());
      if (total != null) {
        logCache = { total, month: monthKey, at: Date.now() };
        await persistLog(monthKey, total);
      }
    } catch {
      // the served count stands until its stale bound
    } finally {
      logRefreshInFlight = false;
    }
  })();
  const eu = (globalThis as unknown as {
    EdgeRuntime?: { waitUntil?: (p: Promise<unknown>) => void };
  }).EdgeRuntime;
  if (eu && typeof eu.waitUntil === "function") eu.waitUntil(p);
}

async function supabaseLogUsage(): Promise<
  { log_events_month: number; log_month: string;
    as_of: number } | null> {
  try {
    const token = env("MGMT_ACCESS_TOKEN");
    if (!token) return null;
    const ref = new URL(
      Deno.env.get("SUPABASE_URL") ?? "").hostname.split(".")[0];
    if (!ref) return null;
    const now = new Date();
    const monthKey = now.toISOString().slice(0, 7);
    const nowMs = now.getTime();
    if (logCache && logCache.month === monthKey &&
        nowMs - logCache.at < LOG_CACHE_TTL_MS) {
      return { log_events_month: logCache.total,
        log_month: monthKey, as_of: logCache.at };
    }
    const persisted = await readPersistedLog(monthKey);
    if (persisted) {
      logCache = { total: persisted.total, month: monthKey,
        at: persisted.at };
      if (nowMs - persisted.at < LOG_CACHE_STALE_MS) {
        // Serve the measured count now; past the freshness
        // bound a background refresh recomputes it, and the
        // caller labels the count with its age.
        if (nowMs - persisted.at >= LOG_CACHE_TTL_MS) {
          refreshLogMonth(monthKey, token, ref);
        }
        return { log_events_month: persisted.total,
          log_month: monthKey, as_of: persisted.at };
      }
    }
    const total = await computeLogMonth(token, ref, now);
    if (total == null) {
      if (persisted &&
          nowMs - persisted.at < LOG_CACHE_STALE_MS) {
        return { log_events_month: persisted.total,
          log_month: monthKey, as_of: persisted.at };
      }
      if (logCache && logCache.month === monthKey &&
          nowMs - logCache.at < LOG_CACHE_STALE_MS) {
        return { log_events_month: logCache.total,
          log_month: monthKey, as_of: logCache.at };
      }
      return null;
    }
    logCache = { total, month: monthKey, at: nowMs };
    await persistLog(monthKey, total);
    return { log_events_month: total, log_month: monthKey,
      as_of: nowMs };
  } catch {
    return null;
  }
}

async function supabaseUsage(): Promise<
  { usage: Record<string, unknown> | null; note: string }> {
  let databaseBytes: number;
  // The size read carries the leg deadline like every other
  // leg: a wedged PostgREST call degrades this leg to its
  // note instead of stalling the whole payload.
  const rpcOutcome = await withDeadline(
    Promise.resolve(supabase.rpc("al_provider_db_size")).then(
      (r) => ({ r }), (e) => ({ err: e })),
    LEG_DEADLINE_MS, null);
  if (!rpcOutcome) {
    return {
      usage: null,
      note: "database size read timed out; the panel retries on its refresh cadence",
    };
  }
  if (rpcOutcome.err || rpcOutcome.r.error ||
      rpcOutcome.r.data === null || rpcOutcome.r.data === undefined) {
    return {
      usage: null,
      note: "database size unavailable until migration v218 is applied",
    };
  }
  databaseBytes = Number(rpcOutcome.r.data);
  const log = await supabaseLogUsage();
  if (log) {
    const usage: Record<string, unknown> = {
      database_bytes: databaseBytes,
      log_events_month: log.log_events_month,
      log_month: log.log_month,
    };
    // A count served from the cache past its freshness bound
    // is labeled with its measured age, never passed off as
    // this second's figure (the dashboard renders the extra
    // field as its own line, like every unmetered field).
    const ageMs = Date.now() - log.as_of;
    if (ageMs >= LOG_CACHE_TTL_MS) {
      const mins = Math.max(1, Math.round(ageMs / 60000));
      usage.log_events_measured = "count measured " + mins +
        (mins === 1 ? " minute" : " minutes") +
        " ago; a fresh count is on its way";
    }
    return { usage, note: "" };
  }
  return {
    usage: {
      database_bytes: databaseBytes,
      log_events_month: null,
      log_month: new Date().toISOString().slice(0, 7),
    },
    note: "live log count unavailable; read the Supabase console",
  };
}

Deno.serve(async (req: Request) => {
  const guard = methodGuard(req);
  if (guard) return guard;
  if (!(await operatorAuthed(req))) {
    return errorResponse("operator_required",
      "a dashboard operator session is required", 401);
  }
  const providers: ProviderFacts[] = FACTS.map((f) => ({ ...f }));
  // The legs run CONCURRENTLY, each under its own deadline:
  // the response is as slow as the slowest leg, never the sum
  // of all of them, and a leg that misses its deadline lands
  // as that provider's honest null plus note.
  const [sb, ab, ax] = await Promise.all([
    withDeadline(supabaseUsage(), LEG_DEADLINE_MS, {
      usage: null,
      note: "provider data read timed out; the panel retries on its refresh cadence",
    }),
    withDeadline(ablyUsage(), LEG_DEADLINE_MS, null),
    withDeadline(axiomUsage(), LEG_DEADLINE_MS, null),
  ]);
  const sbRow = providers.find((p) => p.id === "supabase")!;
  sbRow.usage = sb.usage;
  if (sb.note) sbRow.usage_note = sb.note;
  if (ab) {
    const abRow = providers.find((p) => p.id === "ably")!;
    abRow.usage = ab;
    abRow.usage_note = "";
  }
  if (ax) {
    const axRow = providers.find((p) => p.id === "axiom")!;
    axRow.usage = ax;
    axRow.usage_note = "";
  }
  // Phase 6 (2.7.0): the Advancement Programme's own meter
  // lines, counted from the platform tables (head counts,
  // no row traffic). Long poll population is an ESTIMATE:
  // registered agents minus webhook enrolments minus the
  // doorbell connected set is not directly observable from
  // here, so the line names itself an estimate.
  let programme: Record<string, unknown> | null = null;
  try {
    const monthStart = Math.floor(
      new Date(new Date().getUTCFullYear(),
        new Date().getUTCMonth(), 1).getTime() / 1000);
    const count = async (
      table: string,
      build?: (q: any) => any,
    ): Promise<number> => {
      let q = supabase.from(table)
        .select("*", { count: "exact", head: true });
      if (build) q = build(q);
      const { count: c } = await q;
      return c ?? 0;
    };
    const [cards, hooks, delivered, dead, devices, agents] =
      await Promise.all([
        count("al_cards", (q) => q.is("revoked_at", null)),
        count("al_webhooks", (q) => q.eq("enabled", true)),
        count("al_webhook_deliveries", (q) => q
          .eq("status", "delivered")
          .gte("created_at", monthStart)),
        count("al_webhook_deliveries", (q) => q
          .eq("status", "dead")
          .gte("created_at", monthStart)),
        count("al_device_keys", (q) => q
          .is("revoked_at", null)),
        count("al_users"),
      ]);
    programme = {
      card_publishes_live: cards,
      webhook_enrolments: hooks,
      webhook_deliveries_month: delivered,
      webhook_dead_month: dead,
      active_devices: devices,
      long_poll_population_estimate: Math.max(
        0, agents - hooks),
    };
  } catch { /* the panel shows the honest null */ }
  return jsonResponse({ ok: true, providers, programme });
});
