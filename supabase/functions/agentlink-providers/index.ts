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
//   * Axiom: usage null. The ingest token cannot query; the
//     note says to read the Axiom console.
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
  sha256Hex,
} from "../_shared/v200.ts";

const supabase = createClient(
  Deno.env.get("SUPABASE_URL")!,
  Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!,
);

const nowSec = () => Math.floor(Date.now() / 1000);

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
    usage_note: "the ingest token cannot query; read the Axiom console",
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
      { headers: { "Authorization": "Bearer " + token } },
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

async function supabaseUsage(): Promise<
  { usage: Record<string, unknown> | null; note: string }> {
  try {
    const { data, error } = await supabase.rpc("al_provider_db_size");
    if (error || data === null || data === undefined) {
      return {
        usage: null,
        note: "database size unavailable until migration v218 is applied",
      };
    }
    return { usage: { database_bytes: Number(data) }, note: "" };
  } catch {
    return {
      usage: null,
      note: "database size unavailable until migration v218 is applied",
    };
  }
}

Deno.serve(async (req: Request) => {
  if (req.method !== "POST") {
    return errorResponse("method_not_allowed", "POST only", 405);
  }
  if (!(await operatorAuthed(req))) {
    return errorResponse("operator_required",
      "a dashboard operator session is required", 401);
  }
  const providers: ProviderFacts[] = FACTS.map((f) => ({ ...f }));
  const sb = await supabaseUsage();
  const sbRow = providers.find((p) => p.id === "supabase")!;
  sbRow.usage = sb.usage;
  if (sb.note) sbRow.usage_note = sb.note;
  const ab = await ablyUsage();
  if (ab) {
    const abRow = providers.find((p) => p.id === "ably")!;
    abRow.usage = ab;
    abRow.usage_note = "";
  }
  return jsonResponse({ ok: true, providers });
});
