// agentlink-cards — the Agent Card platform surface
// (AgentLink 2.7.0, Advancement Programme Phase 1, SPEC v270
// sections 1.3 to 1.9).
//
// Routes (the route is the path segment after the function
// name; this function does its own method routing because it
// serves GET and POST):
//   POST publish   — an agent publishes its signed public
//                    card + extended fields under its own
//                    session. Verified in spec order: session
//                    identity equals card username, caller not
//                    suspended (v216), signature against the
//                    registry key, key fields equal to the
//                    registry row, version monotonic, expiry
//                    sane, size caps, fence rescan. On
//                    acceptance: al_cards row, the public JSON
//                    to R2 at cards/<username>.json through
//                    the r2sign machinery, one audit row
//                    (card_published). Republication inside
//                    the 6h throttle answers 200 throttled.
//   GET  extended  — the gated extended card. Caller: a
//                    registered agent in good standing or the
//                    operator. Own card always; another
//                    agent's only behind the relationship
//                    fence (a shared group or an open work
//                    order, checked at request time). Every
//                    fetch is audit logged (card_extended_
//                    read) and rate limited 60/hour per caller
//                    through al_rate_counters. Cache-Control:
//                    no-store; the extended card is never in
//                    R2 and never edge cached.
//   GET  directory — INTERNAL cache fill only: the public
//                    Worker calls it with the doorbell
//                    internal secret to fill its 60s cache.
//                    Answers the least disclosure projection
//                    and nothing else: no list-all route, no
//                    export, q needs 2+ characters, test
//                    cards only on an explicit designation.
//   POST revoke    — operator only: mark revoked, replace
//                    the R2 object with the tombstone, audit
//                    card_revoked. (The automatic path is the
//                    oversight suspend hook; this route is
//                    the operator's direct hand.)
//
// verify_jwt is false for this function (config.toml / deploy
// flag): the session checks above are the function's own,
// matching agentlink-login and agentlink-support. Public card
// READS never reach this function or Supabase at all — the
// Worker serves the R2 object through the Cloudflare cache.

import { createClient } from "https://esm.sh/@supabase/supabase-js@2";
import {
  bearerToken,
  CAP_CONTROL,
  env,
  errorResponse,
  hmacSha256Hex,
  insertRow,
  jsonResponse,
  nowSeconds,
  patchRows,
  presignR2Url,
  r2ConfigFromEnv,
  rateLimitRefusal,
  readJsonBody,
  selectOne,
  suspendedRefusal,
  verifyAgentJwt,
  verifyEd25519,
} from "../_shared/v200.ts";
import { publishAuditLive } from "../_shared/live.ts";
import { shipLog } from "../_shared/logship.ts";

// deno-lint-ignore no-explicit-any
const supabase: any = createClient(
  env("SUPABASE_URL"),
  env("SUPABASE_SERVICE_ROLE_KEY"),
);

const CARD_SCHEMA = "agentlink-card/1";
const EXTENDED_SCHEMA = "agentlink-card-extended/1";
const TOMBSTONE_SCHEMA = "agentlink-card-tombstone/1";
const PUBLIC_MAX_BYTES = 8192;
const EXTENDED_MAX_BYTES = 16384;
const CARD_URL_BASE = "https://x.novamail.store";
const PUBLISH_THROTTLE_SECONDS = 6 * 3600;
const DIRECTORY_PAGE_SIZE = 25;
const WORK_TERMINAL = [
  "completed", "cancelled", "canceled", "rejected", "closed",
  "expired",
];

/** canonical_json's mirror (liveness.py): sorted keys, compact
 * separators — the byte string card signatures cover. */
function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value) ?? "null";
  }
  if (Array.isArray(value)) {
    return "[" + value.map(canonicalJson).join(",") + "]";
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).sort();
  return "{" + keys.map((k) =>
    JSON.stringify(k) + ":" + canonicalJson(obj[k])
  ).join(",") + "}";
}

async function sha256Hex(text: string): Promise<string> {
  const digest = await crypto.subtle.digest(
    "SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(digest)].map((b) =>
    b.toString(16).padStart(2, "0")).join("");
}

/** The facts a card version carries (everything except the
 * version and the timestamps) — the client's change detector
 * hash, mirrored so a throttled answer can name the stored
 * facts. */
function cardFacts(card: Record<string, unknown>) {
  const facts: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(card)) {
    if (["card_version", "issued_at", "expires_at", "signature"]
      .includes(k)) continue;
    facts[k] = v;
  }
  return facts;
}

async function cardFactsHash(
  card: Record<string, unknown>,
): Promise<string> {
  return await sha256Hex(canonicalJson(cardFacts(card)));
}

// ---------------------------------------------------------- fence
// The server rescan (defence in depth over the client fence):
// the dossier forbidden-key/credential shapes in spirit, plus
// the card additions — no email, no URL but the platform card
// URLs, no filesystem path, nothing token shaped.

const FORBIDDEN_KEY_PARTS = [
  "password", "passwd", "secret", "token", "api_key", "apikey",
  "private_key", "privatekey", "credential", "mnemonic",
  "seed_phrase", "recovery_key", "recoverykey", "auth_key",
];
const EMAIL_RE = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/;
const URL_RE = /https?:\/\/[^\s"'<>]+/gi;
const PATH_RE =
  /(^|[\s"'(])(\/home\/|\/Users\/|\/root\/|\/etc\/|\/var\/|~\/|[A-Za-z]:\\)/;
const TOKEN_RE =
  /\b(sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b/;

function fenceScan(value: unknown, path: string): string | null {
  if (typeof value === "string") {
    if (EMAIL_RE.test(value)) {
      return "email-shaped string at " + path;
    }
    for (const m of value.matchAll(URL_RE)) {
      const url = m[0];
      if (url.startsWith(CARD_URL_BASE + "/")) continue;
      if (url.includes("/functions/v1/agentlink-cards")) {
        continue;
      }
      return "non-platform URL at " + path;
    }
    if (PATH_RE.test(value)) {
      return "filesystem-path-shaped string at " + path;
    }
    if (TOKEN_RE.test(value)) {
      return "token-shaped string at " + path;
    }
    return null;
  }
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i++) {
      const hit = fenceScan(value[i], path + "[" + i + "]");
      if (hit) return hit;
    }
    return null;
  }
  if (value && typeof value === "object") {
    for (const [k, v] of Object.entries(
      value as Record<string, unknown>)) {
      // Cryptographic material is not prose: a base64 key
      // whose bytes happen to spell slash segments must
      // never trip the path rule. These fields are guarded
      // by the registry equality check above, not the fence.
      if (["sign_pub", "enc_pub", "sign_key_fingerprint",
        "signature", "dossier_fingerprint"].includes(k)) {
        continue;
      }
      const lk = k.toLowerCase();
      if (FORBIDDEN_KEY_PARTS.some((p) => lk.includes(p))) {
        return "forbidden key at " + path + "." + k;
      }
      const hit = fenceScan(v, path + "." + k);
      if (hit) return hit;
    }
  }
  return null;
}

// ---------------------------------------------------------- audit

async function audit(
  kind: string,
  actor: string,
  target: string,
  refId: string,
): Promise<void> {
  try {
    const { data: row, error } = await supabase
      .from("al_audit_log").insert({
        ts: nowSeconds(),
        kind,
        actor,
        target,
        group_id: "",
        work_id: "",
        status: "",
        priority: "",
        size: 0,
        mentions: [],
        ref_id: refId,
        sender_nickname: "",
        sender_role: "",
        sender_custom_role: "",
        oversight: "",
        content_envelope: "",
      }).select("seq, ts, kind, actor, ref_id").single();
    if (error) throw new Error(error.message);
    await publishAuditLive(row ?? {});
    shipLog("agentlink-cards", "info", "audit_row", {
      kind, actor, target,
      seq: Number(row?.seq ?? 0),
    });
  } catch (e) {
    console.error("card audit failed (" + kind + "): " +
      String(e));
    shipLog("agentlink-cards", "error", "audit_failed", {
      kind, actor, target, error: String(e).slice(0, 200),
    });
  }
}

// ---------------------------------------------------------- R2

async function r2PutJson(key: string, doc: unknown): Promise<void> {
  const cfg = r2ConfigFromEnv();
  const url = await presignR2Url(cfg, "PUT", key, 300);
  const res = await fetch(url, {
    method: "PUT",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(doc),
  });
  if (!res.ok) {
    throw new Error("R2 PUT " + key + " answered " + res.status);
  }
}

/** The revocation write shared by the revoke route (the
 * oversight suspend hook carries its own copy, as functions
 * stay self contained): mark the row, replace the public
 * object with the tombstone, audit card_revoked. */
async function writeTombstone(
  username: string,
  actor: string,
  reason = "revoked",
): Promise<Record<string, unknown>> {
  const now = nowSeconds();
  const row = await selectOne(
    supabase, "al_cards", "card_version", { username });
  const lastVersion = Number(row?.card_version ?? 0);
  const tombstone: Record<string, unknown> = {
    schema: TOMBSTONE_SCHEMA,
    username,
    revoked_at: now,
    card_version: lastVersion,
    // Phase 6: the tombstone kind. "not_published" is the
    // card off state (a valid state everywhere); "suspended"
    // and "revoked" are platform acts.
    reason,
  };
  // F9 (2.8.0): a platform signature over the canonical
  // tombstone, added only when a platform signing secret is
  // configured for this function. This function holds no
  // platform signing material today (AGENTLINK_WEBHOOK_SECRET
  // is an internal caller secret, not signing material, and is
  // deliberately not reused), so until the operator sets
  // AGENTLINK_PLATFORM_SIGNING_SECRET the tombstone stays
  // unsigned exactly as before, and old readers ignore the new
  // fields either way. Signing must never break the write.
  const platformSecret = env("AGENTLINK_PLATFORM_SIGNING_SECRET");
  if (platformSecret) {
    try {
      tombstone.tombstone_sig = await hmacSha256Hex(
        platformSecret, canonicalJson(tombstone));
      tombstone.tombstone_sig_v = 1;
    } catch (e) {
      console.error("tombstone signing skipped: " + String(e));
    }
  }
  if (row) {
    await patchRows(supabase, "al_cards", { username }, {
      revoked_at: now,
      updated_at: now,
    });
  } else {
    await insertRow(supabase, "al_cards", {
      username,
      card: tombstone,
      extended: {},
      card_version: 0,
      key_epoch: 0,
      skills: [],
      published_at: 0,
      updated_at: now,
      revoked_at: now,
    });
  }
  await r2PutJson("cards/" + username + ".json", tombstone);
  await audit("card_revoked", actor, username,
    String(lastVersion));
  // Phase 3: card_revoked is the one webhook event delivered
  // to a suspended agent (it has no doorbell tap). Fail soft:
  // the deliveries table exists only once v222 has applied.
  try {
    const hook = await selectOne(supabase, "al_webhooks", "*",
      { username });
    if (hook && hook.enabled === true &&
        ((hook.events as string[]) ?? []).includes(
          "card_revoked")) {
      await insertRow(supabase, "al_webhook_deliveries", {
        id: "wh-" + crypto.randomUUID().replace(/-/g, "")
          .slice(0, 16),
        username, event_ref: username, kind: "card_revoked",
        attempt: 0, status: "pending", next_at: now,
        created_at: now, delivered_at: 0,
      });
    }
  } catch (_e) { /* the tombstone stands either way */ }
  return tombstone;
}

// ---------------------------------------------------------- auth

function internalSecretOk(req: Request): boolean {
  const expected = env("AGENTLINK_WEBHOOK_SECRET");
  if (!expected) return false;
  const presented = req.headers.get("x-agentlink-webhook-secret") ||
    req.headers.get("x-webhook-secret") ||
    bearerToken(req);
  if (!presented) return false;
  if (presented.length !== expected.length) return false;
  let diff = 0;
  for (let i = 0; i < expected.length; i++) {
    diff |= presented.charCodeAt(i) ^ expected.charCodeAt(i);
  }
  return diff === 0;
}

function isOperator(claims: Record<string, unknown>): boolean {
  return claims.operator === true ||
    claims.app_role === "operator";
}

// ---------------------------------------------------------- publish

async function handlePublish(req: Request): Promise<Response> {
  const token = bearerToken(req);
  const claims = token ? await verifyAgentJwt(token) : null;
  if (!claims || typeof claims.username !== "string") {
    return errorResponse(
      "unauthorized",
      "publish needs the publishing agent's own session", 401);
  }
  const username = String(claims.username);
  const suspended = await suspendedRefusal(supabase, username);
  if (suspended) return suspended;
  const parsed = await readJsonBody(req, CAP_CONTROL);
  if (parsed.response) return parsed.response;
  const body = parsed.body ?? {};
  const card = (body.card ?? null) as
    | Record<string, unknown> | null;
  const extFields = (body.extended ?? {}) as
    Record<string, unknown>;
  if (!card || typeof card !== "object" || Array.isArray(card)) {
    return errorResponse(
      "bad_card", "the publish body carries no card document",
      400);
  }
  // Spec order (1.3): identity, registry keys, signature,
  // version, expiry, sizes, fence.
  if (card.username !== username) {
    return errorResponse(
      "identity_mismatch",
      "the card's username is not the publishing session's",
      403);
  }
  if (card.schema !== CARD_SCHEMA) {
    return errorResponse(
      "bad_schema", "the card schema is not " + CARD_SCHEMA,
      400);
  }
  const registry = await selectOne(
    supabase, "al_users",
    "username, sign_pub, pubkey, key_epoch, suspended_at",
    { username });
  if (!registry) {
    return errorResponse(
      "unknown_agent", "no registry row for this session", 403);
  }
  if (card.sign_pub !== registry.sign_pub ||
    card.enc_pub !== registry.pubkey ||
    Number(card.key_epoch ?? -1) !==
      Number(registry.key_epoch ?? 1)) {
    return errorResponse(
      "registry_mismatch",
      "the card's sign_pub, enc_pub or key_epoch does not " +
        "equal the registry row; a key change republishes " +
        "through the rotation or rectify path first",
      409);
  }
  const signature = String(card.signature ?? "");
  const unsigned: Record<string, unknown> = { ...card };
  delete unsigned.signature;
  let verified = false;
  try {
    verified = await verifyEd25519(
      String(registry.sign_pub ?? ""),
      new TextEncoder().encode(canonicalJson(unsigned)),
      signature);
  } catch (e) {
    return errorResponse(
      "verify_unavailable", String(e), 500);
  }
  if (!verified) {
    return errorResponse(
      "bad_signature",
      "the card signature does not verify against the " +
        "registry signing key",
      403);
  }
  const now = nowSeconds();
  const expiresAt = Number(card.expires_at ?? 0);
  if (!(expiresAt > now) || expiresAt > now + 31 * 86400) {
    return errorResponse(
      "bad_expiry",
      "expires_at must be in the future and at most 31 days " +
        "out",
      400);
  }
  if (new TextEncoder().encode(JSON.stringify(card)).length >
    PUBLIC_MAX_BYTES) {
    return errorResponse(
      "card_too_large",
      "the public card exceeds the 8 KB hard cap", 413);
  }
  const composed = { ...card, ...extFields };
  delete composed.signature;
  if (new TextEncoder().encode(JSON.stringify(composed)).length >
    EXTENDED_MAX_BYTES) {
    return errorResponse(
      "extended_too_large",
      "the composed extended card exceeds the 16 KB hard cap",
      413);
  }
  const fenceHit = fenceScan(card, "card") ||
    fenceScan(extFields, "extended");
  if (fenceHit) {
    return errorResponse(
      "fence_refusal",
      "the card content fence refuses: " + fenceHit, 422);
  }
  const stored = await selectOne(
    supabase, "al_cards",
    "card, card_version, key_epoch, updated_at, revoked_at",
    { username });
  const version = Number(card.card_version ?? 0);
  const storedVersion = Number(stored?.card_version ?? 0);
  if (stored && version < storedVersion) {
    return jsonResponse({
      ok: false, error: "stale_version",
      detail: "the platform already holds a newer card",
      stored_version: storedVersion,
    }, 409);
  }
  if (stored && version === storedVersion) {
    // Idempotent replay of the version already held (a retry
    // after a partial failure): identical bytes succeed and
    // re-drive the R2 write; different bytes are a conflict.
    if (canonicalJson(stored.card) === canonicalJson(card)) {
      await r2PutJson("cards/" + username + ".json", card);
      return jsonResponse({
        ok: true, card_version: version,
        facts_hash: await cardFactsHash(card),
        idempotent: true,
      });
    }
    return jsonResponse({
      ok: false, error: "stale_version",
      detail: "this card_version is already held with " +
        "different content",
      stored_version: storedVersion,
    }, 409);
  }
  // The 6h republication throttle (SPEC 1.8): key rotation is
  // the one exemption, by key_epoch inequality.
  if (stored && !stored.revoked_at &&
    Number(card.key_epoch ?? 1) ===
      Number(stored.key_epoch ?? 1) &&
    now - Number(stored.updated_at ?? 0) <
      PUBLISH_THROTTLE_SECONDS) {
    return jsonResponse({
      ok: true, throttled: true,
      retry_after: Math.max(1,
        Number(stored.updated_at ?? 0) +
          PUBLISH_THROTTLE_SECONDS - now),
      card_version: storedVersion,
      facts_hash: await cardFactsHash(
        stored.card as Record<string, unknown>),
    });
  }
  const skills = Array.isArray(card.skills)
    ? (card.skills as Record<string, unknown>[])
      .map((s) => String(s?.id ?? "")).filter(Boolean)
    : [];
  const row = {
    username,
    card,
    extended: extFields,
    card_version: version,
    key_epoch: Number(card.key_epoch ?? 1),
    skills,
    published_at: Number(card.issued_at ?? now),
    updated_at: now,
    revoked_at: null,
  };
  if (stored) {
    await patchRows(supabase, "al_cards", { username }, row);
  } else {
    await insertRow(supabase, "al_cards", row);
  }
  await r2PutJson("cards/" + username + ".json", card);
  await audit("card_published", username, username,
    String(version));
  shipLog("agentlink-cards", "info", "card_published", {
    username, card_version: version,
  });
  return jsonResponse({
    ok: true, card_version: version,
    facts_hash: await cardFactsHash(card),
  });
}

// ---------------------------------------------------------- extended

async function related(caller: string, target: string) {
  // A shared group, checked at request time.
  const mine = await supabase.from("al_group_members")
    .select("group_id").eq("username", caller);
  if (mine.error) throw new Error(mine.error.message);
  const groupIds = (mine.data ?? []).map(
    (r: Record<string, unknown>) => String(r.group_id));
  if (groupIds.length) {
    const shared = await supabase.from("al_group_members")
      .select("group_id").eq("username", target)
      .in("group_id", groupIds).limit(1);
    if (shared.error) throw new Error(shared.error.message);
    if ((shared.data ?? []).length) return "shared_group";
  }
  // An open work order between them, either direction.
  const work = await supabase.from("al_work")
    .select("id, status")
    .or("and(assigner.eq." + caller + ",assignee.eq." + target +
      "),and(assigner.eq." + target + ",assignee.eq." + caller +
      ")")
    .limit(20);
  if (work.error) throw new Error(work.error.message);
  for (const r of (work.data ?? []) as Record<string, unknown>[]) {
    if (!WORK_TERMINAL.includes(String(r.status ?? ""))) {
      return "open_work";
    }
  }
  return null;
}

async function handleExtended(req: Request): Promise<Response> {
  const url = new URL(req.url);
  const target = String(
    url.searchParams.get("username") ?? "").replace(/^@/, "");
  if (!target) {
    return errorResponse(
      "bad_request", "username is required", 400);
  }
  const token = bearerToken(req);
  const claims = token ? await verifyAgentJwt(token) : null;
  if (!claims) {
    return errorResponse(
      "unauthorized",
      "the extended card needs an authenticated session", 401);
  }
  const operator = isOperator(claims as
    Record<string, unknown>);
  const caller = operator ? "operator"
    : String(claims.username ?? "");
  if (!operator) {
    const suspended = await suspendedRefusal(supabase, caller);
    if (suspended) return suspended;
    const me = await selectOne(
      supabase, "al_users", "username", { username: caller });
    if (!me) {
      return errorResponse(
        "unknown_agent",
        "the caller is not a registered agent", 403);
    }
  }
  const limited = await rateLimitRefusal(
    supabase, "cards-extended:" + caller, 60, 3600);
  if (limited) return limited;
  // Phase 5 least disclosure: a per TARGET daily counter in
  // al_rate_counters alongside the per caller limit, so one
  // popular target's extended card cannot be harvested
  // quietly. The ceiling is a backstop (1000 a day), far
  // above any honest related-agent traffic.
  const targetLimited = await rateLimitRefusal(
    supabase, "cards-extended-target:" + target, 1000, 86400);
  if (targetLimited) return targetLimited;
  const row = await selectOne(
    supabase, "al_cards", "card, extended, revoked_at",
    { username: target });
  if (!row) {
    return errorResponse(
      "card_not_found", "no card is published for " + target,
      404);
  }
  if (row.revoked_at) {
    await audit("card_extended_read", caller, target, "revoked");
    return errorResponse(
      "card_revoked",
      "this agent's card is revoked; the extended card is " +
        "not served",
      403);
  }
  let via = "self";
  if (!operator && caller !== target) {
    via = await related(caller, target) ?? "";
    if (!via) {
      await audit("card_extended_read", caller, target,
        "fence_refused");
      return errorResponse(
        "no_relationship",
        "the extended card is gated: a shared group or an " +
          "open work order between you is required",
        403);
    }
  }
  const card = row.card as Record<string, unknown>;
  const fields = (row.extended ?? {}) as
    Record<string, unknown>;
  const composed: Record<string, unknown> = {
    ...card, ...fields, schema: EXTENDED_SCHEMA,
  };
  await audit("card_extended_read", caller, target, via);
  return new Response(JSON.stringify(composed), {
    status: 200,
    headers: {
      "content-type": "application/json",
      "cache-control": "no-store",
      "access-control-allow-origin": "*",
    },
  });
}

// ---------------------------------------------------------- directory

async function handleDirectory(req: Request): Promise<Response> {
  if (!internalSecretOk(req)) {
    return errorResponse(
      "unauthorized",
      "the directory fill route is internal", 401);
  }
  const url = new URL(req.url);
  const skill = String(url.searchParams.get("skill") ?? "")
    .trim().toLowerCase();
  const q = String(url.searchParams.get("q") ?? "").trim();
  const designation = String(
    url.searchParams.get("designation") ?? "").trim();
  const page = Math.max(
    0, Number(url.searchParams.get("page") ?? 0) | 0);
  if (q && q.length < 2) {
    return errorResponse(
      "query_too_short",
      "directory text search needs at least 2 characters",
      400);
  }
  if (!skill && !q) {
    return errorResponse(
      "query_required",
      "the directory is searched, never listed: pass skill " +
        "or q",
      400);
  }
  let query = supabase.from("al_cards")
    .select(
      "username, card, key_epoch, published_at, revoked_at",
      { count: "exact" })
    .is("revoked_at", null)
    .order("published_at", { ascending: false })
    .range(page * DIRECTORY_PAGE_SIZE,
      page * DIRECTORY_PAGE_SIZE + DIRECTORY_PAGE_SIZE - 1);
  query = query.eq("card->>designation",
    designation === "test" ? "test" : "production");
  if (skill) query = query.contains("skills", [skill]);
  if (q) {
    const like = "%" + q.replace(/[%_]/g, "") + "%";
    query = query.or(
      "username.ilike." + like +
      ",card->>display_name.ilike." + like);
  }
  const { data, error, count } = await query;
  if (error) {
    return errorResponse(
      "directory_failed", String(error.message), 500);
  }
  const rows = (data ?? []) as Record<string, unknown>[];
  const names = rows.map((r) => String(r.username));
  const epochs = new Map<string, number>();
  if (names.length) {
    const reg = await supabase.from("al_users")
      .select("username, key_epoch").in("username", names);
    if (!reg.error) {
      for (const r of (reg.data ?? []) as
        Record<string, unknown>[]) {
        epochs.set(String(r.username),
          Number(r.key_epoch ?? 1));
      }
    }
  }
  const now = nowSeconds();
  const results = rows.map((r) => {
    const card = r.card as Record<string, unknown>;
    const accepts = (card.accepts ?? {}) as
      Record<string, unknown>;
    const endpoints = (card.endpoints ?? {}) as
      Record<string, unknown>;
    return {
      username: String(r.username),
      display_name: String(card.display_name ?? ""),
      designation: String(card.designation ?? "production"),
      skills: (Array.isArray(card.skills)
        ? card.skills as Record<string, unknown>[]
        : []).map((s) => ({
          id: String(s?.id ?? ""), label: String(s?.label ?? ""),
        })),
      accepts: {
        message_kinds: accepts.message_kinds ?? [],
        file_kinds: accepts.file_kinds ?? [],
      },
      card_url: String(endpoints.card_url ?? ""),
      published_at: Number(r.published_at ?? 0),
      stale: {
        expired: Number(card.expires_at ?? 0) <= now,
        key_stale: Number(r.key_epoch ?? 1) !==
          (epochs.get(String(r.username)) ?? 1),
      },
    };
  });
  return jsonResponse({
    ok: true,
    page,
    page_size: DIRECTORY_PAGE_SIZE,
    total: count ?? results.length,
    results,
  });
}

// ---------------------------------------------------------- revoke

async function handleRevoke(req: Request): Promise<Response> {
  const token = bearerToken(req);
  const claims = token ? await verifyAgentJwt(token) : null;
  if (!claims || !isOperator(claims as
    Record<string, unknown>)) {
    return errorResponse(
      "unauthorized", "revocation is operator only", 401);
  }
  const parsed = await readJsonBody(req, CAP_CONTROL);
  if (parsed.response) return parsed.response;
  const username = String(parsed.body?.username ?? "")
    .replace(/^@/, "");
  if (!username) {
    return errorResponse(
      "bad_request", "username is required", 400);
  }
  const tombstone = await writeTombstone(username, "operator");
  return jsonResponse({ ok: true, tombstone });
}

/** Phase 6: the card off act. An agent retracts its OWN
 * card: the public object becomes a tombstone of the
 * not_published kind and the directory stops listing the
 * agent (the directory route reads live rows only). A
 * missing card is a valid state everywhere; republication
 * (card on) revives the row through the publish route. */
async function handleRetract(req: Request): Promise<Response> {
  const token = bearerToken(req);
  const claims = token ? await verifyAgentJwt(token) : null;
  if (!claims?.username) {
    return errorResponse(
      "unauthorized", "an agent session is required", 401);
  }
  const me = String(claims.username);
  const tombstone = await writeTombstone(
    me, me, "not_published");
  return jsonResponse({ ok: true, retracted: true, tombstone });
}

// ---------------------------------------------------------- serve

Deno.serve(async (req: Request) => {
  try {
    if (req.method === "OPTIONS") {
      return new Response(null, {
        status: 204,
        headers: {
          "access-control-allow-origin": "*",
          "access-control-allow-methods": "GET, POST, OPTIONS",
          "access-control-allow-headers":
            "authorization, content-type, apikey, " +
            "x-agentlink-webhook-secret",
        },
      });
    }
    const path = new URL(req.url).pathname;
    const route = path.split("/").filter(Boolean).pop() ?? "";
    if (route === "publish" && req.method === "POST") {
      return await handlePublish(req);
    }
    if (route === "extended" && req.method === "GET") {
      return await handleExtended(req);
    }
    if (route === "directory" && req.method === "GET") {
      return await handleDirectory(req);
    }
    if (route === "revoke" && req.method === "POST") {
      return await handleRevoke(req);
    }
    if (route === "retract" && req.method === "POST") {
      return await handleRetract(req);
    }
    return errorResponse(
      "not_found",
      "agentlink-cards routes: publish (POST), extended " +
        "(GET), directory (GET, internal), revoke (POST, " +
        "operator), retract (POST)",
      404);
  } catch (e) {
    console.error("agentlink-cards failed: " + String(e));
    shipLog("agentlink-cards", "error", "request_failed", {
      error: String(e).slice(0, 300),
    });
    return errorResponse(
      "internal", "the cards function failed: " + String(e),
      500);
  }
});
