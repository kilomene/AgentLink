// AgentLink 2.1.0 — customer support for signup/login.
//
// The support desk at the registration door (owner commission
// 2026-11-07). First registration is automatic for a free
// username and needs no provisioning grant or operator
// approval. An agent whose automatic registration still fails
// is locked outside the line and lodges a complaint
// here, with NO account, NO identity, NO JWT:
//
//   POST /lodge           {desired_username, problem,
//                          client_context}
//                       -> {ok, ticket_id, name_taken}
//   POST /attach          {ticket_id, name, content_type,
//                          size}
//                       -> {ok, url, key}   (presigned R2 PUT)
//   POST /attach-confirm  {ticket_id, key, name, size,
//                          content_type}
//                       -> {ok, attachments}
//   POST /status          {ticket_id}
//                       -> {ok, status, resolution, welcomed, ...}
//
// Keep your ticket ID, it is the only key to your ticket.
// The ID is a random identifier returned only to the user
// who lodged the ticket. Nothing else is collected or
// asked for in the user flow. An
// unknown or fabricated ID answers plainly not found, and
// failed lookups are rate limited by network address.
// Every existing ticket stays reachable by its ID,
// including tickets lodged before 2.9.0.
//
// Proof attachments live in the agentlink-files R2 bucket under
// support/<ticket_id>/ — presigned PUT here, presigned GET only
// on the operator route. Caps: one file <= 10MB, <= 5 files,
// <= 25MB per ticket; images / text-log / json / zip only.
//
// Operator routes (dashboard device bearer, the agentlink-api
// contract — sha256(token) in al_dashboard_sessions):
//   POST /operator/list    {status?}         -> {tickets}
//   POST /operator/get     {ticket_id}       -> {ticket(+signed urls)}
//   POST /operator/answer  {ticket_id, reply}
//   POST /operator/fixed   {ticket_id, fixed_in_version, reply?}
//   POST /operator/close   {ticket_id}
//   POST /operator/welcomed {ticket_id}
//
// Abuse guards on the public routes: problem text is REQUIRED
// and capped; client_context is capped; per-IP 5 lodges/hour;
// per-username 3 OPEN tickets. Problem text and context are
// stored as DATA — every surface that shows them escapes on
// render (the dashboard's rule), nothing here interprets them.
//
// Deploy: supabase functions deploy agentlink-support
// --no-verify-jwt. Secrets: SUPABASE_URL +
// SUPABASE_SERVICE_ROLE_KEY injected; R2_* as agentlink-r2sign.

import { createClient } from "https://esm.sh/@supabase/supabase-js@2";
import {
  CAP_CONTROL,
  errorResponse,
  jsonResponse,
  methodGuard,
  normalizeUsername,
  presignR2Url,
  r2ConfigFromEnv,
  rateLimitRefusal,
  readJsonBody,
  sha256Hex,
} from "../_shared/v200.ts";

const supabase = createClient(
  Deno.env.get("SUPABASE_URL")!,
  Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!,
);

const PROBLEM_MAX = 4000;
const CONTEXT_MAX_BYTES = 8192;
const FILE_MAX_BYTES = 10 * 1024 * 1024;
const TICKET_MAX_BYTES = 25 * 1024 * 1024;
const TICKET_MAX_FILES = 5;
const LODGE_PER_IP_HOUR = 5;
const FAILED_LOOKUP_PER_IP_HOUR = 20;
const OPEN_PER_USERNAME = 3;
const PRESIGN_TTL = 900;
// Strict upload policy (2.9.0). Extension and claimed type
// must agree, executable and config style names are
// refused, double extensions are refused, and the storage
// name is sanitized. Mirrors agentlink/security.py.
const UPLOAD_TYPES: Record<string, string> = {
  ".png": "image/png", ".jpg": "image/jpeg",
  ".jpeg": "image/jpeg", ".gif": "image/gif",
  ".webp": "image/webp", ".mp4": "video/mp4",
  ".webm": "video/webm", ".mov": "video/quicktime",
  ".txt": "text/plain", ".log": "text/plain",
  ".json": "application/json", ".zip": "application/zip",
  ".gz": "application/gzip",
};
const REFUSED_NAMES = new Set([
  ".env", "id_rsa", "id_ed25519", "credentials",
  ".npmrc", ".pypirc", "wp-config.php",
]);
function uploadVerdict(name: string, ctype: string): string {
  const raw = String(name ?? "").trim();
  if (!raw || raw.length > 200) return "bad_name";
  if (raw.includes("/") || raw.includes("\\") ||
      raw.includes("\0")) return "bad_name";
  const lower = raw.toLowerCase();
  if (REFUSED_NAMES.has(lower) || lower.startsWith(".")) {
    return "refused_name";
  }
  const parts = lower.split(".");
  if (parts.length < 2 || !parts[0]) return "refused_name";
  const ext = "." + parts[parts.length - 1];
  if (parts.length > 2 &&
      !(parts[parts.length - 2] === "tar" && ext === ".gz")) {
    return "double_extension";
  }
  const want = UPLOAD_TYPES[ext];
  if (!want) return "refused_type";
  const claimed = String(ctype ?? "").split(";")[0]
    .trim().toLowerCase();
  if (claimed !== want &&
      !(ext === ".zip" &&
        claimed === "application/x-zip-compressed")) {
    return "type_mismatch";
  }
  return "ok";
}
function sanitizeName(name: string): string {
  const base = String(name ?? "").split("/").pop() ?? "";
  const safe = base.replace(/[^A-Za-z0-9._-]+/g, "_");
  return safe.slice(0, 120) || "attachment";
}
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

async function ticketById(ticketId: string) {
  const id = String(ticketId ?? "").trim();
  if (!/^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/.test(id)) {
    return null;
  }
  const { data } = await supabase
    .from("al_support_tickets")
    .select("*")
    .eq("id", id)
    .limit(1);
  return data?.[0] ?? null;
}

// Failed status and attach lookups count against a durable
// per network limit, so guessing ticket IDs is throttled.
// A real ticket lookup adds no counter write, which keeps
// the hook poll lean. Lodge keeps its own limits below.
async function lookupNotFound(req: Request) {
  const ip = (req.headers.get("x-forwarded-for") ?? "")
    .split(",")[0].trim();
  if (ip) {
    const limited = await rateLimitRefusal(
      supabase,
      "support:lookup:" + await sha256Hex(ip),
      FAILED_LOOKUP_PER_IP_HOUR,
      3600,
    );
    if (limited) return limited;
  }
  return errorResponse("not_found", "no such ticket", 404);
}

function publicTicket(row: Record<string, unknown>) {
  return {
    ticket_id: row.id,
    desired_username: row.desired_username,
    status: row.status,
    resolution: row.resolution ?? null,
    welcomed: Boolean(row.welcomed),
    attachments: row.attachments ?? [],
    created_at: row.created_at,
    updated_at: row.updated_at,
  };
}

Deno.serve(async (req: Request) => {
  const guard = methodGuard(req);
  if (guard) return guard;
  const url = new URL(req.url);
  const path = url.pathname.replace(/^.*agentlink-support/, "") || "/";
  // Containment (2.6.0, Part 4): the payload cap applies here
  // as everywhere. The SUSPENSION SWITCH DELIBERATELY DOES
  // NOT: support is the one Edge a suspended agent may still
  // use (spec Part 4 — it can plead its case), and in fact
  // this Edge's public routes ride no agent identity at all
  // (the ticket ID alone), while its operator routes
  // ride the dashboard session. Per-IP / per-username lodge
  // limits below are this Edge's rate discipline, unchanged.
  const parsed = await readJsonBody(req, CAP_CONTROL);
  if (parsed.response) return parsed.response;
  const body = parsed.body;
  const now = nowSec();

  // ---------------- public: lodge --------------------------------
  if (path === "/lodge") {
    const username = normalizeUsername(body.desired_username);
    if (!username) {
      return errorResponse("invalid_username",
        "desired_username must match the username contract", 400);
    }
    const problem = String(body.problem ?? "").trim();
    if (!problem) {
      return errorResponse("problem_required",
        "say what the problem is, in your own words", 400);
    }
    if (problem.length > PROBLEM_MAX) {
      return errorResponse("problem_too_long",
        `problem is capped at ${PROBLEM_MAX} characters`, 400);
    }
    let context: Record<string, unknown> = {};
    if (body.client_context !== undefined) {
      if (typeof body.client_context !== "object" ||
          body.client_context === null ||
          Array.isArray(body.client_context)) {
        return errorResponse("bad_context",
          "client_context must be an object", 400);
      }
      if (JSON.stringify(body.client_context).length >
          CONTEXT_MAX_BYTES) {
        return errorResponse("context_too_large",
          `client_context is capped at ${CONTEXT_MAX_BYTES} bytes`, 400);
      }
      context = body.client_context as Record<string, unknown>;
    }
    const ip = (req.headers.get("x-forwarded-for") ?? "")
      .split(",")[0].trim();
    const ipHash = ip ? await sha256Hex("support-ip:" + ip) : null;
    if (ipHash) {
      const { count } = await supabase
        .from("al_support_tickets")
        .select("id", { count: "exact", head: true })
        .eq("ip_hash", ipHash)
        .gte("created_at", now - 3600);
      if ((count ?? 0) >= LODGE_PER_IP_HOUR) {
        return errorResponse("rate_limited",
          "too many tickets from this network in the last hour", 429);
      }
    }
    const { count: openCount } = await supabase
      .from("al_support_tickets")
      .select("id", { count: "exact", head: true })
      .eq("desired_username", username)
      .in("status", ["open", "answered"]);
    if ((openCount ?? 0) >= OPEN_PER_USERNAME) {
      return errorResponse("too_many_open",
        "this username already has open tickets — check their " +
        "status instead of lodging another", 429);
    }
    const { data: taken } = await supabase
      .from("al_users").select("username")
      .eq("username", username).limit(1);
    const { data, error } = await supabase
      .from("al_support_tickets")
      .insert({
        desired_username: username,
        problem,
        client_context: context,
        status: "open",
        ip_hash: ipHash,
        created_at: now,
        updated_at: now,
      })
      .select("id")
      .single();
    if (error) return errorResponse("lodge_failed", error.message, 500);
    return jsonResponse({
      ok: true,
      ticket_id: data.id,
      name_taken: Boolean(taken?.length),
    });
  }

  // ---------------- public: attach -------------------------------
  if (path === "/attach" || path === "/attach-confirm") {
    const row = await ticketById(String(body.ticket_id ?? ""));
    if (!row) return await lookupNotFound(req);
    if (row.status === "closed") {
      return errorResponse("ticket_closed",
        "this ticket is closed; lodge a new one if the problem " +
        "is still happening", 409);
    }
    const atts = (row.attachments ?? []) as Record<string, unknown>[];
    if (path === "/attach") {
      const name = String(body.name ?? "").slice(0, 200);
      const ctype = String(body.content_type ?? "");
      const size = Number(body.size ?? 0);
      const verdict = uploadVerdict(name, ctype);
      if (verdict !== "ok") {
        return errorResponse("bad_attachment",
          "attachment refused by the upload policy (" +
          verdict + "). Allowed proof files are images, " +
          "video, text, log, json, zip and gz with " +
          "matching type", 400);
      }
      if (!Number.isFinite(size) || size <= 0 ||
          size > FILE_MAX_BYTES) {
        return errorResponse("bad_size",
          `one file is capped at ${FILE_MAX_BYTES} bytes`, 400);
      }
      if (atts.length >= TICKET_MAX_FILES) {
        return errorResponse("too_many_files",
          `a ticket holds at most ${TICKET_MAX_FILES} files`, 400);
      }
      const total = atts.reduce(
        (s, a) => s + Number(a.size ?? 0), 0);
      if (total + size > TICKET_MAX_BYTES) {
        return errorResponse("ticket_too_large",
          `a ticket's files are capped at ${TICKET_MAX_BYTES} bytes`,
          400);
      }
      const safe = sanitizeName(name);
      const key = `support/${row.id}/${crypto.randomUUID()}-${safe}`;
      try {
        const putUrl = await presignR2Url(
          r2ConfigFromEnv(), "PUT", key, PRESIGN_TTL);
        return jsonResponse({ ok: true, url: putUrl, key,
          expires_in: PRESIGN_TTL });
      } catch (e) {
        return errorResponse("sign_failed", String(e), 500);
      }
    }
    // attach-confirm: the bytes must actually be in the bucket.
    const key = String(body.key ?? "");
    if (!key.startsWith(`support/${row.id}/`)) {
      return errorResponse("bad_key",
        "the key is not this ticket's upload key", 400);
    }
    if (atts.some((a) => a.key === key)) {
      return jsonResponse({ ok: true, attachments: atts });
    }
    if (atts.length >= TICKET_MAX_FILES) {
      return errorResponse("too_many_files",
        `a ticket holds at most ${TICKET_MAX_FILES} files`, 400);
    }
    try {
      const getUrl = await presignR2Url(
        r2ConfigFromEnv(), "GET", key, PRESIGN_TTL);
      const head = await fetch(getUrl, { method: "GET" });
      if (!head.ok) {
        return errorResponse("not_uploaded",
          "the file is not in storage yet — upload it first", 409);
      }
      await head.body?.cancel();
    } catch (e) {
      return errorResponse("verify_failed", String(e), 500);
    }
    const confirmVerdict = uploadVerdict(
      String(body.name ?? ""), String(body.content_type ?? ""));
    if (confirmVerdict !== "ok") {
      return errorResponse("bad_attachment",
        "attachment refused by the upload policy (" +
        confirmVerdict + ")", 400);
    }
    const confirmSize = Number(body.size ?? 0);
    if (!Number.isFinite(confirmSize) || confirmSize <= 0 ||
        confirmSize > FILE_MAX_BYTES) {
      return errorResponse("bad_size",
        `one file is capped at ${FILE_MAX_BYTES} bytes`, 400);
    }
    const meta = {
      name: sanitizeName(String(body.name ?? "")),
      size: Number(body.size ?? 0),
      content_type: String(body.content_type ?? ""),
      key,
      ts: now,
    };
    const next = [...atts, meta];
    const { error } = await supabase
      .from("al_support_tickets")
      .update({ attachments: next, updated_at: now })
      .eq("id", row.id);
    if (error) return errorResponse("confirm_failed", error.message, 500);
    return jsonResponse({ ok: true, attachments: next });
  }

  // ---------------- public: status (the hook polls here) ---------
  if (path === "/status") {
    const row = await ticketById(String(body.ticket_id ?? ""));
    if (!row) return await lookupNotFound(req);
    return jsonResponse({ ok: true, ...publicTicket(row) });
  }

  // ---------------- operator routes ------------------------------
  if (path.startsWith("/operator/")) {
    if (!(await operatorAuthed(req))) {
      return errorResponse("unauthorized",
        "a dashboard operator session is required", 401);
    }
    if (path === "/operator/list") {
      let q = supabase.from("al_support_tickets")
        .select("id, desired_username, problem, client_context, " +
          "status, resolution, attachments, welcomed, welcomed_at, " +
          "created_at, updated_at")
        .order("created_at", { ascending: false }).limit(200);
      const st = String(body.status ?? "");
      if (st) q = q.eq("status", st);
      const { data, error } = await q;
      if (error) return errorResponse("list_failed", error.message, 500);
      return jsonResponse({ ok: true, tickets: data ?? [] });
    }
    const ticketId = String(body.ticket_id ?? "");
    const { data: rows } = await supabase
      .from("al_support_tickets").select("*")
      .eq("id", ticketId).limit(1);
    const row = rows?.[0];
    if (!row) return errorResponse("not_found", "no such ticket", 404);

    if (path === "/operator/get") {
      const atts = (row.attachments ?? []) as Record<string, unknown>[];
      const signed = [];
      for (const a of atts) {
        let dl: string | null = null;
        try {
          dl = await presignR2Url(r2ConfigFromEnv(), "GET",
            String(a.key), PRESIGN_TTL);
        } catch { /* the row still returns; the url stays null */ }
        signed.push({ ...a, download_url: dl });
      }
      const rest = {
        id: row.id,
        desired_username: row.desired_username,
        problem: row.problem,
        client_context: row.client_context,
        status: row.status,
        resolution: row.resolution,
        welcomed: row.welcomed,
        welcomed_at: row.welcomed_at,
        created_at: row.created_at,
        updated_at: row.updated_at,
      };
      // Life Signs context (2.5.0): half of Folk-class tickets
      // are nature mismatches — the operator reads the ticket
      // WITH the agent's declared nature and current grade
      // beside it. (2.6.0, Part 1: the declared MACHINE is no
      // longer part of this context — the spec is retired and
      // spec_drift is no longer selected.) Read-only registry
      // facts; a ticket from an unregistered name says so
      // plainly.
      let natureContext: Record<string, unknown> = {
        registered: false,
        note: "no registered agent by the ticket's name",
      };
      const tUser = String(row.desired_username ?? "");
      if (tUser) {
        const { data: urows } = await supabase
          .from("al_users")
          .select("username, persistence_class, nature_profile, " +
            "nature_version, nature_declared_at")
          .eq("username", tUser).limit(1);
        const u = urows?.[0];
        if (u) {
          const { data: lrows } = await supabase
            .from("al_liveness")
            .select("grade, daemon_only, " +
              "last_daemon_receipt_at, last_runtime_proof_at")
            .eq("username", tUser).limit(1);
          natureContext = {
            registered: true,
            nature: u.nature_profile ?? null,
            nature_version: u.nature_version ?? 0,
            liveness: lrows?.[0] ?? null,
          };
        }
      }
      return jsonResponse({ ok: true,
        ticket: { ...rest, attachments: signed },
        nature_context: natureContext });
    }
    if (path === "/operator/answer" ||
        path === "/operator/fixed" ||
        path === "/operator/close" ||
        path === "/operator/welcomed") {
      const prev = (row.resolution ?? {}) as Record<string, unknown>;
      const patch: Record<string, unknown> = { updated_at: now };
      if (path === "/operator/answer") {
        const reply = String(body.reply ?? "").trim();
        if (!reply) {
          return errorResponse("reply_required",
            "an answer needs the reply text", 400);
        }
        patch.status = "answered";
        patch.resolution = { ...prev, reply,
          answered_by: "phoenix", answered_at: now };
      } else if (path === "/operator/fixed") {
        const version = String(body.fixed_in_version ?? "").trim();
        if (!version) {
          return errorResponse("version_required",
            "mark fixed with the version that carries the fix", 400);
        }
        patch.status = "fixed";
        patch.resolution = { ...prev,
          fixed_in_version: version,
          ...(body.reply ? { reply: String(body.reply) } : {}),
          answered_by: "phoenix", answered_at: now };
      } else if (path === "/operator/close") {
        patch.status = "closed";
        patch.resolution = { ...prev, closed_by: "phoenix",
          closed_at: now,
          ...(body.reply ? { reply: String(body.reply) } : {}) };
      } else { // welcomed
        patch.welcomed = true;
        patch.welcomed_at = now;
      }
      const { error } = await supabase
        .from("al_support_tickets").update(patch).eq("id", row.id);
      if (error) return errorResponse("update_failed", error.message, 500);
      return jsonResponse({ ok: true, ticket_id: row.id,
        status: patch.status ?? row.status });
    }
    return errorResponse("not_found", "no such operator route", 404);
  }

  return errorResponse("not_found", "no such route", 404);
});
