// agentlink-webhooks — signed webhooks, enrolment and delivery
// (AgentLink 2.7.0, Advancement Programme Phase 3, SPEC v270
// Phase 3).
//
// Routes (own method routing, like agentlink-cards):
//   POST set     — enrol or update {url, events} under the
//                  agent's own session. The URL must be https
//                  and must not resolve to a private or
//                  loopback address (checked at enrolment and
//                  again at every delivery attempt). The
//                  signing secret is generated HERE (32 random
//                  bytes), returned exactly once in this
//                  response, and stored only as secret_enc
//                  (AES-GCM under AGENTLINK_WEBHOOK_SIGNING_KEY).
//   POST show    — the caller's enrolment facts (never the
//                  secret), plus min_poll_seconds for the long
//                  poll fallback discipline.
//   POST test    — send the signed test event now; answers
//                  with the receiver's status code.
//   POST disable — enabled=false. Deliveries stop; the
//                  enrolment row (and its secret) remain so a
//                  later set re-enables without rotation.
//   POST rotate  — a new secret, returned once; deliveries
//                  sign with it from the next attempt. The
//                  receiver side accepts the old secret for a
//                  24h overlap (agentlink/webhook.py).
//   POST deliver — INTERNAL (doorbell secret): the pg_cron
//                  tick's target. Claims at most 50 due
//                  deliveries and attempts each with a 5s
//                  timeout. Payloads are metadata only, capped
//                  at 2 KB. Retry ladder 1m, 5m, 25m, 2h, 12h,
//                  then dead (6 attempts over ~14.6h); a 4xx
//                  other than 408/429 is dead on the second
//                  identical response. Dead writes one
//                  al_alerts row (kind webhook_dead) and one
//                  audit row; three deads in 7 days auto
//                  disables the webhook.
//
// verify_jwt is false for this function (deploy flag): the
// session checks are the function's own, matching
// agentlink-cards. The deliver route is internal-secret only.

import { createClient } from "https://esm.sh/@supabase/supabase-js@2";
import {
  bearerToken,
  CAP_CONTROL,
  env,
  errorResponse,
  jsonResponse,
  nowSeconds,
  rateLimitRefusal,
  readJsonBody,
  selectOne,
  suspendedRefusal,
  verifyAgentJwt,
} from "../_shared/v200.ts";
import { publishAuditLive } from "../_shared/live.ts";
import { shipLog } from "../_shared/logship.ts";

// deno-lint-ignore no-explicit-any
const supabase: any = createClient(
  env("SUPABASE_URL"),
  env("SUPABASE_SERVICE_ROLE_KEY"),
);

const KNOWN_EVENTS = ["message", "mention", "work_assigned",
  "work_status", "card_revoked"];
const RETRY_DELAYS = [60, 300, 1500, 7200, 43200];
const MIN_POLL_SECONDS = 45;
const PAYLOAD_CAP = 2048;

function refuse(reason: string, detail = "", status = 400): Response {
  return errorResponse(reason, detail || reason, status);
}

// ---------------------------------------------------------- crypto

function b64(bytes: Uint8Array): string {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s);
}

function unb64(text: string): Uint8Array {
  const s = atob(text);
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
  return out;
}

async function signingKey(): Promise<CryptoKey> {
  const raw = unb64(env("AGENTLINK_WEBHOOK_SIGNING_KEY"));
  return await crypto.subtle.importKey(
    "raw", raw, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
}

async function sealSecret(secret: Uint8Array): Promise<string> {
  const key = await signingKey();
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt(
    { name: "AES-GCM", iv }, key, secret));
  return `v1.${b64(iv)}.${b64(ct)}`;
}

async function openSecret(sealed: string): Promise<Uint8Array> {
  const parts = sealed.split(".");
  if (parts.length !== 3 || parts[0] !== "v1") {
    throw new Error("bad secret_enc shape");
  }
  const key = await signingKey();
  const pt = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: unb64(parts[1]) }, key, unb64(parts[2]));
  return new Uint8Array(pt);
}

async function keyIdFor(secret: Uint8Array): Promise<string> {
  const digest = new Uint8Array(
    await crypto.subtle.digest("SHA-256", secret));
  return [...digest].map((b) => b.toString(16).padStart(2, "0"))
    .join("").slice(0, 12);
}

async function signHeaders(
  secret: Uint8Array, body: string, ts: number,
): Promise<Record<string, string>> {
  const key = await crypto.subtle.importKey(
    "raw", secret, { name: "HMAC", hash: "SHA-256" }, false,
    ["sign"]);
  const mac = new Uint8Array(await crypto.subtle.sign(
    "HMAC", key, new TextEncoder().encode(`${ts}.${body}`)));
  const hex = [...mac].map((b) => b.toString(16).padStart(2, "0"))
    .join("");
  return {
    "X-AgentLink-Signature": `t=${ts},v1=${hex}`,
    "X-AgentLink-Key-Id": await keyIdFor(secret),
  };
}

// ---------------------------------------------------------- SSRF fence

function ipIsPrivate(ip: string): boolean {
  if (ip.includes(":")) {
    const v = ip.toLowerCase();
    return v === "::1" || v.startsWith("fe80:") ||
      v.startsWith("fc") || v.startsWith("fd") || v === "::";
  }
  const p = ip.split(".").map((x) => Number(x));
  if (p.length !== 4 || p.some((x) => Number.isNaN(x))) return true;
  return p[0] === 10 || p[0] === 127 || p[0] === 0 ||
    (p[0] === 172 && p[1] >= 16 && p[1] <= 31) ||
    (p[0] === 192 && p[1] === 168) ||
    (p[0] === 169 && p[1] === 254);
}

async function urlRefusal(urlText: string): Promise<string | null> {
  let url: URL;
  try {
    url = new URL(urlText);
  } catch {
    return "bad_url";
  }
  if (url.protocol !== "https:") return "url_must_be_https";
  const host = url.hostname;
  if (!host) return "bad_url";
  if (/^\d+\.\d+\.\d+\.\d+$/.test(host) || host.includes(":")) {
    return ipIsPrivate(host) ? "url_resolves_private" : null;
  }
  let addrs: string[] = [];
  try {
    const a = await Deno.resolveDns(host, "A");
    const aaaa = await Deno.resolveDns(host, "AAAA");
    addrs = [...a, ...aaaa];
  } catch {
    return "url_unresolvable";
  }
  if (!addrs.length) return "url_unresolvable";
  if (addrs.some((a) => ipIsPrivate(a))) {
    return "url_resolves_private";
  }
  return null;
}

// ---------------------------------------------------------- audit

async function audit(
  kind: string, actor: string, target: string, refId: string,
  status = "",
): Promise<void> {
  try {
    const { data: row, error } = await supabase
      .from("al_audit_log").insert({
        ts: nowSeconds(), kind, actor, target, group_id: "",
        work_id: "", status, priority: "", size: 0, mentions: [],
        ref_id: refId, sender_nickname: "", sender_role: "",
        sender_custom_role: "", oversight: "",
        content_envelope: "",
      }).select("seq, ts, kind, actor, ref_id").single();
    if (error) throw new Error(error.message);
    await publishAuditLive(row ?? {});
  } catch (e) {
    console.error("webhook audit failed (" + kind + "): " +
      String(e));
    shipLog("agentlink-webhooks", "error", "audit_failed", {
      kind, actor,
    });
  }
}

// ---------------------------------------------------------- helpers

async function hookRow(username: string) {
  return await selectOne(supabase, "al_webhooks", "*", { username });
}

function internalSecretOk(req: Request): boolean {
  const expected = env("AGENTLINK_WEBHOOK_SECRET");
  if (!expected) return false;
  const presented = req.headers.get("x-agentlink-webhook-secret") ||
    req.headers.get("x-webhook-secret") || bearerToken(req);
  if (!presented || presented.length !== expected.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < expected.length; i++) {
    diff |= presented.charCodeAt(i) ^ expected.charCodeAt(i);
  }
  return diff === 0;
}

async function summaryFor(kind: string, ref: string): Promise<string> {
  if (kind === "card_revoked") return "card revoked";
  const row = await selectOne(supabase, "al_audit_log",
    "actor, target, kind, status", { ref_id: ref });
  if (!row) return `${kind} ${ref}`;
  if (kind === "message" || kind === "mention") {
    return `message from ${row.actor}`;
  }
  return `work ${ref} ${row.status || kind}`;
}

async function postSigned(
  hook: Record<string, unknown>,
  payload: Record<string, unknown>,
): Promise<{ code: number; network: boolean }> {
  const bad = await urlRefusal(String(hook.url));
  if (bad) return { code: 0, network: true };
  const secret = await openSecret(String(hook.secret_enc));
  const body = JSON.stringify(payload);
  const headers = await signHeaders(secret, body, nowSeconds());
  try {
    const resp = await fetch(String(hook.url), {
      method: "POST",
      headers: { "Content-Type": "application/json", ...headers },
      body,
      signal: AbortSignal.timeout(5000),
    });
    await resp.body?.cancel();
    return { code: resp.status, network: false };
  } catch {
    return { code: 0, network: true };
  }
}

async function markDead(
  d: Record<string, unknown>, why: string,
): Promise<void> {
  const now = nowSeconds();
  await supabase.from("al_webhook_deliveries")
    .update({ status: "dead", delivered_at: now })
    .eq("id", String(d.id));
  await supabase.from("al_alerts").insert({
    id: "al-" + crypto.randomUUID().slice(0, 12),
    kind: "webhook_dead",
    subject: String(d.username),
    detail: `delivery ${d.id} (${d.kind}) died: ${why}`,
    status: "open", reminders: 0, last_reminder_at: 0,
    created_at: now, resolved_at: 0,
  });
  await audit("webhook_dead", "system", String(d.username),
    String(d.id), why);
  const since = now - 7 * 86400;
  const { count } = await supabase.from("al_webhook_deliveries")
    .select("id", { count: "exact", head: true })
    .eq("username", String(d.username)).eq("status", "dead")
    .gte("delivered_at", since);
  if ((count ?? 0) >= 3) {
    await supabase.from("al_webhooks")
      .update({ enabled: false, updated_at: now })
      .eq("username", String(d.username));
    await audit("webhook_auto_disabled", "system",
      String(d.username), "", "three_dead_in_7_days");
  }
}

// ---------------------------------------------------------- routes

async function routeSet(
  me: string, body: Record<string, unknown>,
): Promise<Response> {
  const url = String(body.url ?? "");
  const bad = await urlRefusal(url);
  if (bad) return refuse(bad, url);
  const events = ((body.events as unknown[]) ?? [])
    .map((e) => String(e));
  if (!events.length || events.some(
      (e) => !KNOWN_EVENTS.includes(e))) {
    return refuse("bad_events",
      "events must be a non-empty subset of " +
      KNOWN_EVENTS.join(", "));
  }
  const existing = await hookRow(me);
  const now = nowSeconds();
  if (existing) {
    await supabase.from("al_webhooks").update({
      url, events, enabled: true, updated_at: now,
    }).eq("username", me);
    const secret = await openSecret(String(existing.secret_enc));
    return jsonResponse({
      ok: true, enrolled: true, rotated: false,
      key_id: await keyIdFor(secret),
      min_poll_seconds: MIN_POLL_SECONDS,
    });
  }
  const secret = crypto.getRandomValues(new Uint8Array(32));
  await supabase.from("al_webhooks").insert({
    username: me, url, secret_enc: await sealSecret(secret),
    events, enabled: true, created_at: now, updated_at: now,
  });
  await audit("webhook_enrolled", me, "", "");
  return jsonResponse({
    ok: true, enrolled: true, rotated: false,
    secret: b64(secret), key_id: await keyIdFor(secret),
    min_poll_seconds: MIN_POLL_SECONDS,
  });
}

async function routeShow(me: string): Promise<Response> {
  const hook = await hookRow(me);
  if (!hook) {
    return jsonResponse({
      ok: true, enrolled: false,
      min_poll_seconds: MIN_POLL_SECONDS,
    });
  }
  const secret = await openSecret(String(hook.secret_enc));
  const { data: last } = await supabase
    .from("al_webhook_deliveries")
    .select("status, delivered_at, created_at")
    .eq("username", me)
    .order("created_at", { ascending: false }).limit(1);
  return jsonResponse({
    ok: true, enrolled: true, url: hook.url,
    events: hook.events, enabled: hook.enabled === true,
    key_id: await keyIdFor(secret),
    last_delivery: (last ?? [])[0] ?? null,
    min_poll_seconds: MIN_POLL_SECONDS,
  });
}

async function routeTest(me: string): Promise<Response> {
  const hook = await hookRow(me);
  if (!hook) return refuse("not_enrolled");
  if (hook.enabled !== true) return refuse("webhook_disabled");
  const out = await postSigned(hook, {
    event: "test", ts: nowSeconds(), username: me, ref: "",
    summary: "agentlink webhook test",
  });
  await audit("webhook_test", me, "", "", String(out.code));
  if (out.network) return refuse("receiver_unreachable", "", 502);
  return jsonResponse({ ok: out.code >= 200 && out.code < 300,
    status_code: out.code });
}

async function routeDisable(me: string): Promise<Response> {
  const hook = await hookRow(me);
  if (!hook) return refuse("not_enrolled");
  await supabase.from("al_webhooks")
    .update({ enabled: false, updated_at: nowSeconds() })
    .eq("username", me);
  await audit("webhook_disabled", me, "", "");
  return jsonResponse({ ok: true, enabled: false });
}

async function routeRotate(me: string): Promise<Response> {
  const hook = await hookRow(me);
  if (!hook) return refuse("not_enrolled");
  const secret = crypto.getRandomValues(new Uint8Array(32));
  await supabase.from("al_webhooks").update({
    secret_enc: await sealSecret(secret),
    updated_at: nowSeconds(),
  }).eq("username", me);
  await audit("webhook_rotated", me, "", "");
  return jsonResponse({
    ok: true, rotated: true, secret: b64(secret),
    key_id: await keyIdFor(secret),
  });
}

async function routeDeliver(): Promise<Response> {
  const now = nowSeconds();
  const { data: due } = await supabase
    .from("al_webhook_deliveries")
    .select("*").eq("status", "pending")
    .lte("next_at", now)
    .order("next_at", { ascending: true }).limit(50);
  let delivered = 0, retried = 0, dead = 0;
  for (const d of (due ?? []) as Record<string, unknown>[]) {
    const hook = await hookRow(String(d.username));
    if (!hook || hook.enabled !== true ||
        !((hook.events as string[]) ?? []).includes(
          String(d.kind))) {
      await supabase.from("al_webhook_deliveries")
        .update({ status: "dead", delivered_at: now })
        .eq("id", String(d.id));
      dead++;
      continue;
    }
    const payload: Record<string, unknown> = {
      event: String(d.kind), ts: Number(d.created_at),
      username: String(d.username), ref: String(d.event_ref),
      summary: await summaryFor(String(d.kind),
        String(d.event_ref)),
    };
    let body = JSON.stringify(payload);
    if (body.length > PAYLOAD_CAP) {
      payload.summary = String(payload.summary)
        .slice(0, 256);
      body = JSON.stringify(payload).slice(0, PAYLOAD_CAP);
    }
    const out = await postSigned(hook, payload);
    const attempt = Number(d.attempt ?? 0);
    if (!out.network && out.code >= 200 && out.code < 300) {
      await supabase.from("al_webhook_deliveries")
        .update({ status: "delivered", delivered_at: nowSeconds(),
          last_code: out.code })
        .eq("id", String(d.id));
      delivered++;
      continue;
    }
    const hard4xx = !out.network && out.code >= 400 &&
      out.code < 500 && out.code !== 408 && out.code !== 429;
    if (hard4xx && attempt >= 1 &&
        Number(d.last_code ?? 0) === out.code) {
      await markDead(d, `receiver answered ${out.code} twice`);
      dead++;
      continue;
    }
    if (attempt >= RETRY_DELAYS.length) {
      await markDead(d, out.network ? "receiver unreachable"
        : `receiver answered ${out.code}`);
      dead++;
      continue;
    }
    await supabase.from("al_webhook_deliveries")
      .update({ attempt: attempt + 1, last_code: out.code,
        next_at: nowSeconds() + RETRY_DELAYS[attempt] })
      .eq("id", String(d.id));
    retried++;
  }
  shipLog("agentlink-webhooks", "info", "deliver_tick", {
    claimed: (due ?? []).length, delivered, retried, dead,
  });
  return jsonResponse({
    ok: true, claimed: (due ?? []).length, delivered, retried,
    dead,
  });
}

Deno.serve(async (req: Request) => {
  const url = new URL(req.url);
  const route = url.pathname.split("/").filter(Boolean).pop() ?? "";
  if (route === "deliver") {
    if (req.method !== "POST") {
      return refuse("method_not_allowed", "", 405);
    }
    if (!internalSecretOk(req)) {
      return refuse("unauthorized", "internal secret required",
        401);
    }
    return await routeDeliver();
  }
  const parsed = await readJsonBody(req, CAP_CONTROL);
  if (parsed.response) return parsed.response;
  const body = parsed.body;
  const claims = await verifyAgentJwt(bearerToken(req));
  if (!claims) {
    return refuse("unauthorized", "agent session required", 401);
  }
  const me = String(claims.username ?? "");
  const suspended = await suspendedRefusal(supabase, me);
  if (suspended) return suspended;
  const limited = await rateLimitRefusal(
    supabase, `webhooks:${me}`, 60, 3600);
  if (limited) return limited;
  try {
    if (route === "set" && req.method === "POST") {
      return await routeSet(me, body);
    }
    if (route === "show" && req.method === "POST") {
      return await routeShow(me);
    }
    if (route === "test" && req.method === "POST") {
      return await routeTest(me);
    }
    if (route === "disable" && req.method === "POST") {
      return await routeDisable(me);
    }
    if (route === "rotate" && req.method === "POST") {
      return await routeRotate(me);
    }
  } catch (e) {
    return errorResponse("webhook_error", String(e), 500);
  }
  return refuse("unknown_route", route, 404);
});
