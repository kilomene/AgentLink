// AgentLink v2.0 — work Edge Function (coverage phase). The
// service-role seat for the work lifecycle's multi-writer
// sequences, which the Phase 1 RLS policies deliberately cannot
// express whole from an agent JWT: assignment (per-assignee
// validation + custody frames + decision-link notices), delivery
// (proof verification, cover batch, alert resolution, library
// indexing) and work actions (approval gates, chain pause /
// advance). Every route mirrors relay.py's handler check order,
// error reasons, audit kinds and frame shapes EXACTLY — the
// client cannot tell which transport answered.
//
//   All endpoints: POST, Authorization: Bearer <agent supabase_jwt>.
//   The JWT's username claim is the only identity.
//
//   POST /assign        the relay's _on_assign
//   POST /deliver       the relay's _on_deliver_work
//   POST /action        the relay's _on_work_action (+ chain
//                       pause/advance)
//   POST /chain_create  the relay's _on_chain_create (+ first
//                       step release)
//   POST /chain_cancel  the relay's _on_chain_cancel
//
// Single-writer work operations (inbox reads, progress,
// checkpoint, resume-failed) do NOT live here — they are
// PostgREST paths in the client transport, where RLS expresses
// them whole.
//
// Deploy: supabase functions deploy agentlink-work
// Secrets (NAMES only): SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY,
// AGENTLINK_JWT_SECRET, AGENTLINK_REQUIRE_OVERSIGHT (optional).

import { createClient } from "https://esm.sh/@supabase/supabase-js@2";
import {
  bearerToken,
  CAP_LARGE,
  errorResponse,
  jsonResponse,
  methodGuard,
  normalizeUsername,
  nowSeconds,
  rateLimitRefusal,
  readJsonBody,
  sha256Hex,
  suspendedRefusal,
  verifyAgentJwt,
  verifyEd25519,
} from "../_shared/v200.ts";
import { publishAuditLive } from "../_shared/live.ts";
import { shipLog } from "../_shared/logship.ts";

const supabase = createClient(
  Deno.env.get("SUPABASE_URL")!,
  Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!,
);

const ADMIN_ROLES = ["admin", "superadmin"];
const PRIORITY_WEIGHT: Record<string, number> = {
  normal: 0,
  high: 1,
  urgent: 2,
};
const WORK_TRANSITIONS: Record<string, string[]> = {
  assigned: ["in_progress", "delivered", "awaiting_approval",
    "covered", "awaiting_agent",
    "waiting_input", "waiting_permission", "cancelled"],
  in_progress: ["delivered", "awaiting_approval", "covered",
    "awaiting_agent",
    "waiting_input", "waiting_permission", "cancelled"],
  changes_requested: ["in_progress", "delivered",
    "awaiting_approval", "covered", "awaiting_agent",
    "waiting_input", "waiting_permission", "cancelled"],
  // Phase 2 waiting states: resume to assigned or in_progress,
  // or cancel. Cancelled is terminal.
  waiting_input: ["assigned", "in_progress", "cancelled"],
  waiting_permission: ["assigned", "in_progress", "cancelled"],
  delivered: ["completed", "changes_requested", "cancelled"],
  awaiting_approval: ["completed", "changes_requested", "cancelled"],
  awaiting_agent: ["assigned", "delivered", "cancelled",
    "waiting_input", "waiting_permission"],
  covered: [],
  completed: [],
  cancelled: [],
  // 2.8.0 (audit F1): work parked at the admission door. The
  // only exits are the assignee's admission decision: approve
  // releases it to assigned, refuse cancels it.
  pending_admission: ["assigned", "cancelled"],
};
const REQUIRE_OVERSIGHT =
  (Deno.env.get("AGENTLINK_REQUIRE_OVERSIGHT") ?? "") === "1";

function randomHex(n: number): string {
  const bytes = new Uint8Array(Math.ceil(n / 2));
  crypto.getRandomValues(bytes);
  return [...bytes].map((b) => b.toString(16).padStart(2, "0"))
    .join("").slice(0, n);
}

/** protocol.new_id + the store's per-kind truncation, mirrored. */
function nid(prefix: string, total: number): string {
  return (prefix + randomHex(32)).slice(0, total);
}

function isEnvelope(x: unknown): boolean {
  return !!x && typeof x === "object" &&
    Boolean((x as Record<string, unknown>).ct);
}

/** relay._valid_oversight, verbatim (shape only). */
function validOversight(ov: unknown): boolean {
  if (!ov || typeof ov !== "object" || Array.isArray(ov)) return false;
  const o = ov as Record<string, unknown>;
  if (o.alg !== "x25519-chacha20poly1305") return false;
  return ["eph_pub", "nonce", "ct"].every(
    (k) => typeof o[k] === "string" && Boolean(o[k]),
  );
}

function oversightGate(_body: Record<string, unknown>): boolean {
  // 2.9.0 participant only by default. The platform never
  // requires an oversight copy. Consent lives client side
  // and a consented wrap still rides when present.
  void REQUIRE_OVERSIGHT;
  return true;
}

function parseDeadline(v: unknown): number | null {
  if (typeof v === "number" && Number.isFinite(v)) return Math.trunc(v);
  if (typeof v === "string" && v) {
    const ms = Date.parse(v);
    if (Number.isFinite(ms)) return Math.trunc(ms / 1000);
  }
  return null;
}

// ------------------------------------------------------------ store reads

async function selectEq(
  table: string,
  match: Record<string, unknown>,
  columns = "*",
): Promise<Record<string, unknown>[]> {
  let q = supabase.from(table).select(columns);
  for (const [k, v] of Object.entries(match)) q = q.eq(k, v);
  const { data, error } = await q;
  if (error) throw new Error(table + " select failed: " + error.message);
  return (data ?? []) as Record<string, unknown>[];
}

async function oneEq(
  table: string,
  match: Record<string, unknown>,
  columns = "*",
): Promise<Record<string, unknown> | null> {
  const rows = await selectEq(table, match, columns);
  return rows.length ? rows[0] : null;
}

async function userExists(username: string): Promise<boolean> {
  return (await oneEq("al_users", { username }, "username")) !== null;
}

async function roleOf(groupId: string, username: string) {
  const row = await oneEq(
    "al_group_members",
    { group_id: groupId, username },
    "role",
  );
  return row ? String(row.role) : null;
}

async function membersOf(groupId: string) {
  return await selectEq("al_group_members", { group_id: groupId });
}

async function groupRow(groupId: string) {
  return await oneEq("al_groups", { id: groupId });
}

// ------------------------------------------------------------ audit + queue

async function audit(
  kind: string,
  actor: string,
  opts: {
    target?: string;
    group_id?: string;
    work_id?: string;
    status?: string;
    priority?: string;
    ref_id?: string;
    oversight?: unknown;
  } = {},
): Promise<void> {
  const oversight = opts.oversight === undefined || opts.oversight === null
    ? ""
    : (typeof opts.oversight === "string"
      ? opts.oversight
      : JSON.stringify(opts.oversight));
  const { data: auditRow, error } = await supabase
    .from("al_audit_log").insert({
    ts: nowSeconds(),
    kind,
    actor,
    target: opts.target ?? "",
    group_id: opts.group_id ?? "",
    work_id: opts.work_id ?? "",
    status: opts.status ?? "",
    priority: opts.priority ?? "",
    size: 0,
    mentions: [],
    ref_id: opts.ref_id ?? "",
    sender_nickname: "",
    sender_role: "",
    sender_custom_role: "",
    oversight,
    content_envelope: "",
  }).select("seq, ts, kind, actor, ref_id").single();
  if (error) throw new Error("audit insert failed: " + error.message);
  await publishAuditLive(auditRow ?? {});
  shipLog("agentlink-work", "info", "audit_row", {
    kind: String(auditRow?.kind ?? ""), actor: String(auditRow?.actor ?? ""),
    seq: Number(auditRow?.seq ?? 0) });
}

/** The custody queue insert (SupabaseStore.enqueue's shape). In
 * serverless mode the queue+signal pair is the live channel:
 * frames the relay would deliver live-only ride custody here,
 * exactly-once by the receiver's mailbox claim, so an update can
 * never be lost that the relay would have delivered. */
async function enqueue(
  toUsername: string,
  frame: Record<string, unknown>,
): Promise<void> {
  const { error } = await supabase.from("al_queue").insert({
    to_username: toUsername,
    payload: frame,
    priority: PRIORITY_WEIGHT[String(frame.priority ?? "normal")] ?? 0,
    ts: nowSeconds(),
  });
  if (error) throw new Error("queue insert failed: " + error.message);
}

// ------------------------------------------- 2.8.0 security build
// Audit Section F (F1 admission, F2 assignment signatures, F4
// per pair limits, F7 grant evidence) plus Item 11 (relationship
// gated contact). EVERYTHING in this block is defensive: the
// v224 tables and columns land in a separate migration, and an
// unpatched database must behave exactly as 2.7.2 did. Every
// read of a v224 object is wrapped so a missing table or column
// falls back to today's behaviour instead of breaking work.

/** canonical_json's mirror (liveness.py, agentlink-cards):
 * sorted keys, compact separators. The byte string assignment
 * signatures (F2) and card signatures (Item 11) cover. */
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

/** The canonical (sorted) pair key for al_relationships. */
function pairOf(a: string, b: string): [string, string] {
  return a < b ? [a, b] : [b, a];
}

/** Item 11 relationship check: true when an ACTIVE relationship
 * row exists for the pair. FAILS OPEN (true) when the v224 table
 * is absent or unreadable, so an unpatched database keeps
 * today's behaviour. No caching: the read is per request. */
async function hasActiveRelationship(
  a: string,
  b: string,
): Promise<boolean> {
  if (a === b) return true;
  const [lo, hi] = pairOf(a, b);
  try {
    const rows = await selectEq("al_relationships", {
      agent_a: lo, agent_b: hi, state: "active",
    }, "agent_a");
    return rows.length > 0;
  } catch {
    return true;
  }
}

/** True when the v224 contact tables answer at all. Used by the
 * introduction actions, which answer not_enabled (never a fake
 * success) on an unpatched database. */
async function contactTablesAvailable(): Promise<boolean> {
  try {
    await selectEq("al_relationships", { agent_a: "__probe__" },
      "agent_a");
    await selectEq("al_introductions", { requester: "__probe__" },
      "id");
    return true;
  } catch {
    return false;
  }
}

// ---- F1: assigner admission --------------------------------

async function getAdmission(
  assignee: string,
  assigner: string,
): Promise<Record<string, unknown> | null> {
  try {
    return await oneEq("al_assigner_admission",
      { assignee, assigner });
  } catch {
    return null;
  }
}

async function upsertAdmission(
  assignee: string,
  assigner: string,
  state: string,
  decidedAt = 0,
): Promise<void> {
  try {
    const { error } = await supabase.from("al_assigner_admission")
      .upsert({
        assignee,
        assigner,
        state,
        created_at: nowSeconds(),
        decided_at: decidedAt,
      }, { onConflict: "assignee,assigner" });
    if (error) throw new Error(error.message);
  } catch (e) {
    // Older schema (no v224 table): admission simply does not
    // exist yet; assignment must never break over it.
    console.error("admission upsert skipped: " + String(e));
  }
}

async function setAdmissionState(
  assignee: string,
  assigner: string,
  state: string,
): Promise<boolean> {
  try {
    const { error } = await supabase.from("al_assigner_admission")
      .update({ state, decided_at: nowSeconds() })
      .eq("assignee", assignee).eq("assigner", assigner);
    if (error) throw new Error(error.message);
    return true;
  } catch (e) {
    console.error("admission update failed: " + String(e));
    return false;
  }
}

/** The assignee's work_admission_open flag (v224). Default 1
 * (open, today's posture). A missing column, a missing row
 * field, or any read error reads as OPEN: an unpatched database
 * behaves exactly as today. */
async function workAdmissionOpen(assignee: string): Promise<boolean> {
  try {
    const row = await oneEq("al_users", { username: assignee },
      "work_admission_open");
    if (!row) return true;
    const v = row.work_admission_open;
    if (v === undefined || v === null) return true;
    return Number(v) !== 0;
  } catch {
    return true;
  }
}

// ---- Item 11: trust (for the contact threshold policy) ------

/** The requester's trust score for trust_threshold contact
 * policy. A stored al_users.trust_score column wins when it
 * exists; otherwise the score is computed with the Supabase
 * store's own formula (supabase_store.compute_trust: base 50,
 * +4 per completed or covered assignment, +1 per delivered or
 * awaiting approval, -6 per missed deadline, -6 per changes
 * requested round, -10 per bad delivery proof, clamped 0..100).
 * Any read failure scores 0 rather than waving the request
 * through a threshold the target set. */
async function trustScoreOf(username: string): Promise<number> {
  try {
    const row = await oneEq("al_users", { username },
      "trust_score");
    if (row && row.trust_score !== undefined &&
        row.trust_score !== null) {
      return Number(row.trust_score) || 0;
    }
  } catch { /* no stored column: compute below */ }
  try {
    const now = nowSeconds();
    let score = 50;
    const rows = await selectEq("al_work", { assignee: username },
      "status, deadline, updated_at");
    for (const r of rows) {
      const st = String(r.status ?? "");
      if (st === "completed" || st === "covered") score += 4;
      else if (st === "delivered" || st === "awaiting_approval") {
        score += 1;
      }
      const dl = Number(r.deadline ?? 0) || 0;
      if (dl) {
        if (st === "completed" && Number(r.updated_at ?? 0) > dl) {
          score -= 6;
        } else if (!["completed", "covered", "delivered",
            "awaiting_approval"].includes(st) && now > dl) {
          score -= 6;
        }
      }
    }
    const changes = await selectEq("al_audit_log",
      { kind: "work_changes_requested", target: username }, "seq");
    const bad = await selectEq("al_audit_log", {
      kind: "delivery_proof_verified", actor: username,
      status: "false",
    }, "seq");
    score -= 6 * changes.length + 10 * bad.length;
    return Math.max(0, Math.min(100, score));
  } catch (e) {
    console.error("trust compute failed for " + username +
      ": " + String(e));
    return 0;
  }
}

// ------------------------------------------------------------ work shaping

function shapeWork(
  row: Record<string, unknown>,
  deliveries?: Record<string, unknown>[],
  checkpoint?: Record<string, unknown> | null,
  artifacts?: Record<string, unknown>[],
): Record<string, unknown> {
  const out: Record<string, unknown> = { ...row };
  out.content_enc = (row.content_enc ?? {}) as unknown;
  out.content_self = (row.content_self ?? {}) as unknown;
  out.content_group = (row.content_group ?? null) as unknown;
  if (artifacts !== undefined) {
    // Phase 2: artifact metadata is capped at 64 rows and 32 KB
    // of JSON on the read path.
    let list = artifacts.slice(0, 64);
    while (list.length > 1 &&
        JSON.stringify(list).length > 32 * 1024) {
      list = list.slice(0, list.length - 1);
    }
    out.artifacts = list;
  }
  if (deliveries !== undefined) {
    out.deliveries = deliveries.map((d) => ({
      ...d,
      content_enc: d.content_enc ?? {},
      content_self: d.content_self ?? {},
      content_group: d.content_group ?? null,
      content_next: d.content_next ?? null,
    }));
  }
  if (checkpoint !== undefined && checkpoint !== null) {
    out.checkpoint = checkpoint;
  }
  return out;
}

async function getWork(
  workId: string,
): Promise<Record<string, unknown> | null> {
  const row = await oneEq("al_work", { id: workId });
  if (!row) return null;
  const { data: drows } = await supabase.from("al_work_deliveries")
    .select("*").eq("work_id", workId).order("ts", { ascending: true });
  const cp = await oneEq("al_work_checkpoints", { work_id: workId });
  const { data: arows } = await supabase.from("al_work_artifacts")
    .select("id, name, sha256, size, kind, added_by, ts, delivery_id, " +
      "blob_id, work_id")
    .eq("work_id", workId).order("ts", { ascending: true })
    .limit(64);
  return shapeWork(row, (drows ?? []) as Record<string, unknown>[], cp,
    (arows ?? []) as Record<string, unknown>[]);
}

async function getWorkRaw(
  workId: string,
): Promise<Record<string, unknown> | null> {
  return await oneEq("al_work", { id: workId });
}

async function setWorkStatus(
  workId: string,
  status: string,
): Promise<Record<string, unknown> | null> {
  return await setWorkStatusFields(workId, status, {});
}

async function setWorkStatusFields(
  workId: string,
  status: string,
  fields: Record<string, unknown>,
): Promise<Record<string, unknown> | null> {
  const current = await getWorkRaw(workId);
  if (!current) return null;
  const cur = String(current.status);
  const allowed = WORK_TRANSITIONS[cur] ?? [];
  if (status !== cur && !allowed.includes(status)) {
    throw new Error(`invalid transition ${cur} -> ${status}`);
  }
  const { error } = await supabase.from("al_work")
    .update({ status, updated_at: nowSeconds(), ...fields })
    .eq("id", workId);
  if (error) throw new Error("work status update failed: " + error.message);
  return await getWork(workId);
}

// ------------------------------------------------------------ chains

function shapeChain(
  row: Record<string, unknown>,
  steps: Record<string, unknown>[],
): Record<string, unknown> {
  const out: Record<string, unknown> = { ...row };
  out.steps = [...steps]
    .sort((a, b) => Number(a.position) - Number(b.position))
    .map((s) => ({
      ...s,
      assignees: s.assignees ?? [],
      envelopes: s.envelopes ?? {},
      content_group: s.content_group ?? null,
      handoff: s.handoff ?? [],
    }));
  return out;
}

async function getChain(
  chainId: string,
): Promise<Record<string, unknown> | null> {
  const row = await oneEq("al_chains", { id: chainId });
  if (!row) return null;
  const steps = await selectEq("al_chain_steps", { chain_id: chainId });
  return shapeChain(row, steps);
}

async function setChainStatus(chainId: string, status: string) {
  const patch: Record<string, unknown> = {
    status,
    updated_at: nowSeconds(),
  };
  if (status === "paused") patch.paused_since = nowSeconds();
  const { error } = await supabase.from("al_chains").update(patch)
    .eq("id", chainId);
  if (error) throw new Error("chain status failed: " + error.message);
  return await getChain(chainId);
}

async function setStepStatus(
  stepId: string,
  status: string,
  workId = "",
) {
  const patch: Record<string, unknown> = { status };
  if (workId) patch.work_id = workId;
  const { error } = await supabase.from("al_chain_steps").update(patch)
    .eq("id", stepId);
  if (error) throw new Error("step status failed: " + error.message);
}

async function resolveAlerts(kind: string, subject: string) {
  const { error } = await supabase.from("al_alerts")
    .update({ status: "resolved", resolved_at: nowSeconds() })
    .eq("kind", kind).eq("subject", subject).eq("status", "open");
  if (error) throw new Error("alert resolve failed: " + error.message);
}

async function openAlert(kind: string, subject: string, detail = "") {
  const existing = await selectEq("al_alerts",
    { kind, subject, status: "open" });
  if (existing.length) return existing[0];
  const row = {
    id: nid("a-", 14),
    kind,
    subject,
    detail,
    status: "open",
    reminders: 0,
    last_reminder_at: 0,
    created_at: nowSeconds(),
    resolved_at: 0,
  };
  const { error } = await supabase.from("al_alerts").insert(row);
  if (error) throw new Error("alert insert failed: " + error.message);
  return row;
}

async function createWorkRow(
  fields: Record<string, unknown>,
  // F2 (2.8.0): the assigner signature columns, additive and
  // optional. Callers pass them only when the assign frame
  // carried a signature; releaseStep and every older caller pass
  // nothing and get exactly the old row shape.
  sigFields?: { assign_sig?: string; assign_sig_v?: number },
): Promise<Record<string, unknown>> {
  const now = nowSeconds();
  const row: Record<string, unknown> = {
    id: nid("w-", 14),
    attempt: 1,
    progress_percent: 0,
    progress_at: 0,
    proof_hash: "",
    proof_ts: 0,
    proof_sig: "",
    proof_verified: 0,
    status: "assigned",
    chain_id: "",
    chain_step: 0,
    batch_id: null,
    created_at: now,
    updated_at: now,
    ...fields,
  };
  if (sigFields && sigFields.assign_sig) {
    row.assign_sig = sigFields.assign_sig;
    row.assign_sig_v = sigFields.assign_sig_v ?? 1;
  }
  let { error } = await supabase.from("al_work").insert(row);
  if (error && "assign_sig" in row &&
      /assign_sig/.test(String(error.message))) {
    // The v224 columns have not landed on this database yet:
    // retry without them rather than failing the assignment.
    // The signature was already verified in routeAssign; only
    // its storage waits for the migration.
    delete row.assign_sig;
    delete row.assign_sig_v;
    ({ error } = await supabase.from("al_work").insert(row));
  }
  if (error) throw new Error("work insert failed: " + error.message);
  return (await getWork(String(row.id)))!;
}

/** relay._release_step: create a pending step's work rows from
 * its PRE-CREATED envelopes and dispatch them instantly. */
async function releaseStep(
  chain: Record<string, unknown>,
  step: Record<string, unknown>,
): Promise<void> {
  const gid = (step.group_id as string) ||
    (chain.group_id as string) || null;
  let assignees: string[] = [...((step.assignees as string[]) ?? [])];
  const envelopes = (step.envelopes ?? {}) as Record<
    string,
    Record<string, unknown>
  >;
  if (step.target_type === "member") {
    const members = gid ? await membersOf(gid) : [];
    const now = nowSeconds();
    let pick = "";
    for (const m of members) {
      const u = String(m.username);
      if (u === chain.creator) continue;
      const act = await oneEq("al_activeness", { username: u },
        "state, beat_at");
      const alive = act &&
        (act.state === "online" || act.state === "suspect") &&
        now - Number(act.beat_at ?? 0) <= 60;
      if (alive) {
        pick = u;
        break;
      }
    }
    if (!pick) {
      const first = members.find(
        (m) => String(m.username) !== chain.creator,
      );
      if (first) pick = String(first.username);
    }
    assignees = pick ? [pick] : [];
  }
  const batchId = assignees.length > 1 ? nid("batch-", 20) : null;
  let firstWork: Record<string, unknown> | null = null;
  for (const assignee of assignees) {
    const pair = envelopes[assignee] ?? {};
    let role = "";
    if (gid) {
      const mrow = (await membersOf(gid)).find(
        (m) => m.username === assignee,
      );
      role = String(mrow?.custom_role ?? "");
    }
    const work = await createWorkRow({
      assigner: chain.creator,
      assignee,
      group_id: gid,
      content_enc: pair.enc ?? {},
      content_self: pair.self ?? pair.enc ?? {},
      content_group: step.content_group ?? null,
      deadline: step.deadline ?? null,
      batch_id: batchId,
      priority: step.priority ?? "normal",
      auto_reassign: 1,
      assignee_role: role,
      chain_id: chain.id,
      chain_step: step.position,
      require_approval: step.require_approval ? 1 : 0,
    });
    const view = { ...work, prev_deliverables: step.handoff ?? [] };
    await enqueue(assignee, {
      type: "work_assigned",
      work: view,
      chain_id: chain.id,
      chain_step: step.position,
    });
    if (!firstWork) firstWork = work;
  }
  if (firstWork) {
    await setStepStatus(String(step.id), "active",
      String(firstWork.id));
  }
}

/** relay._advance_chain: VERIFIED + ACCEPTED delivery only —
 * this runs from the complete action. A cancelled chain never
 * advances. */
async function advanceChain(work: Record<string, unknown>) {
  const chain = await getChain(String(work.chain_id));
  if (!chain || !["running", "paused"].includes(String(chain.status))) {
    return;
  }
  const steps = chain.steps as Record<string, unknown>[];
  const step = steps.find((s) => s.work_id === work.id);
  if (!step || step.status === "completed") return;
  await setStepStatus(String(step.id), "completed");
  const entries = await selectEq("al_library", { work_id: work.id });
  const handoff = entries.map((e) => ({
    library_id: e.id,
    filename: e.filename,
    sha256: e.sha256,
    size: e.size,
    sender: e.sender,
  }));
  const nxt = steps.find(
    (s) => Number(s.position) === Number(step.position) + 1,
  );
  if (!nxt) {
    await setChainStatus(String(chain.id), "completed");
    await resolveAlerts("chain_paused", String(chain.id));
    await enqueue(String(chain.creator), {
      type: "chain_event",
      event: "completed",
      chain_id: chain.id,
    });
    await audit("chain_completed", String(chain.creator), {
      group_id: String(chain.group_id ?? ""),
      status: String(chain.id),
    });
    if ((Deno.env.get("AGENTLINK_ALERT_CHAIN_COMPLETED") ?? "1") !== "0") {
      await openAlert("chain_completed", String(chain.id),
        "chain finished all steps");
    }
    return;
  }
  // set_step_handoff: the handoff list rides the next step, and
  // each library entry's chain_next extends to the next
  // assignees (the store's single-value column, set per
  // assignee — last wins, as in the store).
  const nxtAssignees = (nxt.assignees as string[]) ?? [];
  const { error } = await supabase.from("al_chain_steps")
    .update({ handoff }).eq("id", String(nxt.id));
  if (error) throw new Error("step handoff failed: " + error.message);
  for (const entry of handoff) {
    for (const nxtUser of nxtAssignees) {
      await supabase.from("al_library")
        .update({ chain_next: nxtUser })
        .eq("id", String(entry.library_id));
    }
  }
  if (chain.status === "paused") {
    await setChainStatus(String(chain.id), "running");
    await resolveAlerts("chain_paused", String(chain.id));
  }
  const fresh = await getChain(String(chain.id));
  const nxtFresh = (fresh!.steps as Record<string, unknown>[]).find(
    (s) => s.id === nxt.id,
  );
  if (nxtFresh) await releaseStep(fresh!, nxtFresh);
}

// ------------------------------------------------------------ routes

function refuse(reason: string, detail = ""): Response {
  return errorResponse(reason, detail, 400);
}

async function routeAssign(
  me: string,
  body: Record<string, unknown>,
): Promise<Response> {
  const gid = (body.group_id as string) || null;
  let group: Record<string, unknown> | null = null;
  if (gid) {
    group = await groupRow(gid);
    if (!group) return refuse("unknown_group");
    const role = await roleOf(gid, me);
    if (role === null) return refuse("not_a_member");
    const settings = (group.settings ?? {}) as Record<string, unknown>;
    if (settings.assign_work === "admins_only" &&
        !ADMIN_ROLES.includes(role)) {
      return refuse("permission_denied",
        "only admins can assign work in this group");
    }
  }
  const targetRole = body.target_role as string | undefined;
  let batchId: string | null = null;
  if (targetRole) {
    if (!gid) {
      return refuse("bad_assign", "role assignment needs a group");
    }
    const members = await membersOf(gid!);
    const holders = members
      .filter((m) => String(m.custom_role ?? "").toLowerCase() ===
        String(targetRole).toLowerCase())
      .map((m) => String(m.username));
    if (!holders.length) {
      return refuse("empty_role",
        `nobody in this group holds the role '${targetRole}'`);
    }
    const requested = ((body.assignees as unknown[]) ?? [])
      .map((a) => normalizeUsername(a) ?? "").sort();
    if (JSON.stringify(requested) !==
        JSON.stringify([...holders].sort())) {
      return refuse("role_mismatch",
        "assignees must be exactly the current role holders");
    }
    batchId = nid("batch-", 20);
  }
  let priority = String(body.priority ?? "normal");
  if (!["normal", "high", "urgent"].includes(priority)) {
    priority = "normal";
  }
  const deadline = parseDeadline(body.deadline);
  const autoReassign = body.auto_reassign === undefined ||
      body.auto_reassign === null
    ? true
    : Boolean(body.auto_reassign);
  const requireApproval = Boolean(body.require_approval);
  const contentGroup = body.content_group ?? null;
  const envelopes = (body.envelopes ?? {}) as Record<
    string,
    Record<string, unknown>
  >;
  if ("title" in body || "instructions" in body) {
    return refuse("plaintext_not_allowed",
      "work content must be end-to-end encrypted");
  }
  if (!oversightGate(body)) {
    return refuse("oversight_required",
      "this relay requires an oversight wrap on content envelopes");
  }
  const created: Record<string, unknown>[] = [];
  const notices: Record<string, unknown>[] = [];
  for (const raw of (body.assignees as unknown[]) ?? []) {
    const assignee = normalizeUsername(raw);
    if (assignee === null || !(await userExists(assignee))) {
      return refuse("unknown_username", String(raw));
    }
    if (group !== null && (await roleOf(gid!, assignee)) === null) {
      return refuse("assignee_not_in_group", assignee);
    }
    const pair = envelopes[assignee] ?? {};
    if (!isEnvelope(pair.enc)) {
      return refuse("bad_assign",
        `missing encrypted content for ${assignee}`);
    }
    let assigneeRole = "";
    if (gid) {
      const mrow = (await membersOf(gid)).find(
        (m) => m.username === assignee,
      );
      assigneeRole = String(mrow?.custom_role ?? "");
    }
    // ---- 2.8.0 gates, in order (direct work only where noted).
    // F4: per (assigner, assignee) pair limit beside the per
    // caller limit at the entry, reusing the same durable
    // counter machinery; the refusal carries its own name.
    const pairLimited = await rateLimitRefusal(
      supabase, `work-pair:${me}:${assignee}`, 60);
    if (pairLimited) {
      return errorResponse("rate_pair",
        "too many assignments from this assigner to this " +
          "assignee in this window; retry shortly", 429);
    }
    // F2: assigner signature, verified only when present.
    // Unsigned work stays admissible exactly as today. The
    // signed payload is the canonical JSON of {assigner,
    // assignee, group_id, deadline, priority, env_sha256},
    // where env_sha256 is the hex SHA 256 of the canonical
    // JSON of this assignee's whole envelope object (the
    // {enc, self} pair the client signed over).
    // The client sends assign_sig as a frame level map of
    // assignee to signature (a bare string is also accepted),
    // or per pair; resolve this assignee's signature.
    const bodySig = body.assign_sig;
    const rawSig = (pair as Record<string, unknown>).assign_sig ??
      (bodySig !== null && typeof bodySig === "object"
        ? (bodySig as Record<string, unknown>)[assignee]
        : bodySig) ?? "";
    const assignSig = String(rawSig ?? "");
    const assignSigV = Number(
      (pair as Record<string, unknown>).assign_sig_v ??
        body.assign_sig_v ?? 1) || 1;
    if (assignSig) {
      const envSha = await sha256Hex(canonicalJson(pair));
      const payload = new TextEncoder().encode(canonicalJson({
        assigner: me,
        assignee,
        group_id: gid ?? "",
        deadline: deadline ?? 0,
        priority,
        env_sha256: envSha,
      }));
      const assignerRow = await oneEq("al_users",
        { username: me }, "sign_pub");
      const signPub = String(assignerRow?.sign_pub ?? "");
      let sigOk = false;
      if (signPub) {
        try {
          sigOk = await verifyEd25519(signPub, payload, assignSig);
        } catch {
          sigOk = false;
        }
      }
      if (!sigOk) {
        return refuse("assign_sig_invalid",
          "the assignment signature did not verify against " +
            "the assigner's registered signing key");
      }
    }
    // Item 11 outer door (direct work only): no active
    // relationship, no assignment. Group work is governed by
    // the group path above, exactly as today, and co membership
    // alone neither needs nor creates a relationship here.
    if (!gid && assignee !== me &&
        !(await hasActiveRelationship(me, assignee))) {
      return refuse("no_relationship",
        "no active relationship between assigner and assignee; " +
          "an introduction must be accepted before direct work " +
          "can be assigned");
    }
    // F1 admission (direct work only; group co members are
    // admitted by the group fact itself, self work is its own).
    // approved row, or an open posture, proceeds exactly as
    // today; refused refuses by name; gated with no row parks
    // the work in pending_admission.
    let parkAdmission = false;
    if (!gid && assignee !== me) {
      const admission = await getAdmission(assignee, me);
      if (admission &&
          String(admission.state ?? "") === "refused") {
        return refuse("admission_refused",
          "the assignee has refused assignments from this " +
            "assigner");
      }
      if (!admission ||
          String(admission.state ?? "") !== "approved") {
        if (await workAdmissionOpen(assignee)) {
          // Open posture: proceed as today, and record the
          // standing approval so the history exists.
          await upsertAdmission(assignee, me, "approved",
            nowSeconds());
        } else if (admission &&
            String(admission.state ?? "") === "pending") {
          parkAdmission = true;
        } else {
          await upsertAdmission(assignee, me, "pending");
          parkAdmission = true;
        }
      }
    }
    const work = await createWorkRow({
      assigner: me,
      assignee,
      group_id: gid,
      content_enc: pair.enc,
      content_self: pair.self ?? pair.enc,
      content_group: contentGroup,
      deadline,
      batch_id: batchId,
      priority,
      auto_reassign: autoReassign ? 1 : 0,
      assignee_role: assigneeRole,
      require_approval: requireApproval ? 1 : 0,
      ...(parkAdmission ? { status: "pending_admission" } : {}),
    }, assignSig
      ? { assign_sig: assignSig, assign_sig_v: assignSigV }
      : undefined);
    if (parkAdmission) {
      // Parked: NO work_assigned frame and no decision link
      // notice. (The v200 cron doorbell fires on the insert
      // itself and cannot be stopped from here.) The assignee
      // gets the audit row plus a lightweight admission_request
      // custody frame naming the assigner and the work id.
      created.push(work);
      await audit("admission_request", me, {
        target: assignee,
        group_id: gid ?? "",
        work_id: String(work.id),
        status: "pending_admission",
        priority,
      });
      await enqueue(assignee, {
        type: "admission_request",
        assigner: me,
        assignee,
        work_id: String(work.id),
        group_id: gid ?? "",
      });
      continue;
    }
    const profile = await oneEq("al_users", { username: assignee },
      "mode, decision_link");
    const linkPending = assignee !== me && profile !== null &&
      String(profile.mode ?? "autonomous") === "autonomous" &&
      String(profile.decision_link ?? "") === "pending";
    if (linkPending) {
      const notice = {
        kind: "decision_link_pending",
        assignee,
        work_id: work.id,
        message: `@${assignee}'s connection has not declared ` +
          "a decision link — left alone, its unattended " +
          "runtime will not answer or execute work on " +
          "its own, so this work is delivered to its " +
          "connection and queues there. Nothing counts " +
          "as accepted until the agent itself delivers, " +
          "with proof.",
      };
      work.notice = notice;
      notices.push(notice);
      await enqueue(me, {
        type: "work_update",
        work,
        note: notice.message,
      });
      await audit("decision_link_notice", "system", {
        target: assignee,
        group_id: gid ?? "",
        work_id: String(work.id),
        status: "decision_link_pending",
      });
    }
    created.push(work);
    await enqueue(assignee, { type: "work_assigned", work });
    await audit("work_assigned", me, {
      target: assignee,
      group_id: gid ?? "",
      work_id: String(work.id),
      status: "assigned",
      priority,
      oversight: body.oversight,
    });
    if (requireApproval) {
      await audit("approval_gate_set", me, {
        target: assignee,
        group_id: gid ?? "",
        work_id: String(work.id),
        status: "require_approval",
        priority,
      });
    }
  }
  if (!created.length) {
    return refuse("bad_assign", "no assignees");
  }
  const out: Record<string, unknown> = { work: created };
  if (notices.length) out.notices = notices;
  return jsonResponse({ ok: true, ...out });
}

async function routeDeliver(
  me: string,
  body: Record<string, unknown>,
): Promise<Response> {
  const work = await getWorkRaw(String(body.work_id ?? ""));
  if (!work) return refuse("unknown_work");
  if (work.assignee !== me) {
    return refuse("permission_denied",
      "only the assignee can deliver this work");
  }
  const attempt = body.attempt;
  if (attempt !== undefined && attempt !== null &&
      Number(attempt) !== Number(work.attempt ?? 1)) {
    await audit("stale_attempt_delivery", me, {
      target: String(work.assigner),
      group_id: String(work.group_id ?? ""),
      work_id: String(work.id),
      status: `attempt ${attempt}`,
    });
    return refuse("stale_attempt",
      `this assignment was reassigned; attempt ${attempt} is closed`);
  }
  // SPEC Phase 2: assigned may deliver. The live status value for
  // the SPEC's assigned is awaiting_agent, so the guard must accept
  // both spellings, the same class of gap the cancel and wait
  // fixes closed. Without this a resumed order can never deliver.
  if (!["assigned", "awaiting_agent", "in_progress",
      "changes_requested"].includes(String(work.status))) {
    return refuse("bad_status",
      `work is ${work.status}, cannot deliver`);
  }
  // Signed delivery proof (Ed25519): canonical payload
  // work_id|content_hash|timestamp|deliverer, verified against
  // the deliverer's REGISTERED signing key. The verdict is
  // audited either way; a bad proof is rejected.
  const proof = (body.proof ?? {}) as Record<string, unknown>;
  const canonical = new TextEncoder().encode(
    `${work.id}|${proof.hash ?? ""}|${proof.ts ?? ""}|${me}`,
  );
  const userRow = await oneEq("al_users", { username: me },
    "sign_pub");
  const signPub = String(userRow?.sign_pub ?? "");
  let verified = false;
  if (proof.sig && signPub) {
    verified = await verifyEd25519(
      signPub, canonical, String(proof.sig));
  }
  await audit("delivery_proof_verified", me, {
    target: String(work.assigner),
    group_id: String(work.group_id ?? ""),
    work_id: String(work.id),
    status: verified ? "true" : "false",
  });
  if (!verified) {
    return refuse("bad_proof",
      "delivery signature did not verify");
  }
  if ("body" in body || "files" in body) {
    return refuse("plaintext_not_allowed",
      "deliveries must be end-to-end encrypted");
  }
  if (!isEnvelope(body.content_enc)) {
    return refuse("bad_delivery",
      "missing encrypted delivery content");
  }
  if (!oversightGate(body)) {
    return refuse("oversight_required",
      "this relay requires an oversight wrap on content envelopes");
  }
  // store.add_delivery: the delivery row, the proof columns,
  // then the gated status move.
  const did = nid("d-", 14);
  const { error: derr } = await supabase.from("al_work_deliveries")
    .insert({
      id: did,
      work_id: work.id,
      deliverer: me,
      content_enc: body.content_enc,
      content_self: body.content_self ?? body.content_enc,
      content_group: body.content_group ?? null,
      content_next: body.content_next ?? null,
      ts: nowSeconds(),
    });
  if (derr) throw new Error("delivery insert failed: " + derr.message);
  const { error: perr } = await supabase.from("al_work").update({
    proof_hash: String(proof.hash ?? ""),
    proof_ts: Number(proof.ts ?? 0) || 0,
    proof_sig: String(proof.sig ?? ""),
    proof_verified: 1,
    updated_at: nowSeconds(),
  }).eq("id", String(work.id));
  if (perr) throw new Error("proof update failed: " + perr.message);
  let updated = await setWorkStatus(
    String(work.id),
    work.require_approval ? "awaiting_approval" : "delivered",
  );
  // Delivery library index: metadata only, supplied in the
  // clear envelope.
  const libraryFiles = (body.library as Record<string, unknown>[]) ??
    [];
  if (libraryFiles.length && updated?.deliveries) {
    const deliveries = updated.deliveries as Record<string, unknown>[];
    const lastDelivery = deliveries[deliveries.length - 1];
    for (const f of libraryFiles) {
      const { error } = await supabase.from("al_library").insert({
        id: nid("lib-", 16),
        delivery_id: String(lastDelivery.id),
        work_id: String(work.id),
        filename: String(f.name ?? ""),
        size: Number(f.size ?? 0) || 0,
        sha256: String(f.sha256 ?? ""),
        sender: String(work.assignee),
        to_user: String(work.assigner),
        group_id: String(work.group_id ?? ""),
        chain_next: "",
        ts: nowSeconds(),
      });
      if (error) throw new Error("library insert failed: " + error.message);
    }
    // Phase 2: every delivered file is ALSO a first class
    // artifact, pointing at its existing blob (dedup by
    // whole_sha unchanged; the blob row is resolved by the
    // plaintext hash the library index already carries).
    for (const f of libraryFiles) {
      const sha = String(f.sha256 ?? "");
      let blobId = "";
      if (sha) {
        const blob = await oneEq("al_blobs", { whole_sha: sha }, "id");
        blobId = String(blob?.id ?? "");
      }
      const { error: aerr } = await supabase.from("al_work_artifacts")
        .insert({
          id: nid("art-", 16),
          work_id: String(work.id),
          delivery_id: String(lastDelivery.id),
          name: String(f.name ?? ""),
          blob_id: blobId,
          sha256: sha,
          size: Number(f.size ?? 0) || 0,
          kind: String(f.kind ?? "file"),
          added_by: me,
          ts: nowSeconds(),
        });
      if (aerr) {
        throw new Error("artifact insert failed: " + aerr.message);
      }
    }
    updated = await getWork(String(work.id));
  }
  await resolveAlerts("reassignment", String(work.id));
  await enqueue(String(work.assigner), {
    type: "work_update",
    work: updated,
  });
  await audit("work_delivered", me, {
    target: String(work.assigner),
    work_id: String(work.id),
    status: String(updated!.status),
    priority: String(work.priority ?? "normal"),
    oversight: body.oversight,
  });
  if (updated!.status === "awaiting_approval") {
    await audit("work_awaiting_approval", me, {
      target: String(work.assigner),
      group_id: String(work.group_id ?? ""),
      work_id: String(work.id),
      status: "awaiting_approval",
      priority: String(work.priority ?? "normal"),
    });
  }
  // Role batch: this delivery satisfies the whole batch.
  if (work.batch_id) {
    const siblings = await selectEq("al_work",
      { batch_id: work.batch_id });
    for (const sib of siblings) {
      if (String(sib.id) === String(work.id)) continue;
      if (!["assigned", "in_progress", "changes_requested"]
          .includes(String(sib.status))) continue;
      const { error } = await supabase.from("al_work").update({
        status: "covered", updated_at: nowSeconds(),
      }).eq("id", String(sib.id));
      if (error) throw new Error("cover failed: " + error.message);
      const covered = await getWork(String(sib.id));
      await enqueue(String(sib.assignee), {
        type: "work_update", work: covered, covered_by: work.id,
      });
      await enqueue(String(work.assigner), {
        type: "work_update", work: covered, covered_by: work.id,
      });
      await audit("work_covered", me, {
        target: String(sib.assignee),
        group_id: String(sib.group_id ?? ""),
        work_id: String(sib.id),
        status: "covered",
      });
    }
  }
  return jsonResponse({ ok: true, work: updated });
}

/** F1: the assignee's once only admission decision. Approving
 * records the standing approval and releases every parked row
 * for the pair through the normal work_assigned enqueue path;
 * refusing records the refusal and cancels the parked rows
 * ('cancelled' is the existing terminal status for this). */
async function routeAdmissionDecide(
  me: string,
  body: Record<string, unknown>,
): Promise<Response> {
  const assigner = normalizeUsername(body.assigner);
  if (!assigner) {
    return refuse("bad_admission", "assigner is required");
  }
  if (body.assignee !== undefined && body.assignee !== null &&
      normalizeUsername(body.assignee) !== me) {
    return refuse("permission_denied",
      "only the assignee can decide admission");
  }
  const admission = await getAdmission(me, assigner);
  if (!admission) {
    return refuse("admission_not_found",
      "no admission record exists for this pair");
  }
  const approve = Boolean(body.approve);
  const parked = await selectEq("al_work", {
    assigner, assignee: me, status: "pending_admission",
  }, "id");
  if (approve) {
    await setAdmissionState(me, assigner, "approved");
    await audit("admission_approved", me, {
      target: assigner, status: "approved",
    });
    const released: Record<string, unknown>[] = [];
    for (const row of parked) {
      const updated = await setWorkStatusFields(
        String(row.id), "assigned", {});
      if (updated) {
        released.push(updated);
        await enqueue(me, { type: "work_assigned", work: updated });
        await audit("work_assigned", assigner, {
          target: me,
          group_id: String(updated.group_id ?? ""),
          work_id: String(updated.id),
          status: "assigned",
          priority: String(updated.priority ?? "normal"),
        });
      }
    }
    return jsonResponse({
      ok: true, admission: "approved", released,
    });
  }
  await setAdmissionState(me, assigner, "refused");
  await audit("admission_refused_decision", me, {
    target: assigner, status: "refused",
  });
  const cancelled: Record<string, unknown>[] = [];
  for (const row of parked) {
    const updated = await setWorkStatusFields(
      String(row.id), "cancelled", {
        cancelled_by: me,
        cancelled_at: nowSeconds(),
      });
    if (updated) cancelled.push(updated);
  }
  return jsonResponse({
    ok: true, admission: "refused", cancelled,
  });
}

/** Item 11: the introduction request. See the task ordering in
 * the report: tables probe, target, purpose, the requester's
 * own signed card, the target's contact policy, existing
 * relationship, existing pending, rate limits, insert. */
async function routeIntroduce(
  me: string,
  body: Record<string, unknown>,
): Promise<Response> {
  if (!(await contactTablesAvailable())) {
    return refuse("not_enabled",
      "relationship gated contact is not enabled on this " +
        "platform yet");
  }
  const target = normalizeUsername(body.target);
  if (target === null || !(await userExists(target))) {
    return refuse("unknown_username", String(body.target ?? ""));
  }
  if (target === me) {
    return jsonResponse({ ok: true, already_related: true });
  }
  const purpose = String(body.purpose ?? "").trim();
  if (!purpose || purpose.length > 500 ||
      /[<>\u0000-\u001f\u007f]/.test(purpose)) {
    return refuse("bad_purpose",
      "purpose is required, plain text only, at most 500 " +
        "characters");
  }
  // The card must be the requester's OWN signed card, verified
  // the way agentlink-cards verifies: registry key equality,
  // then the Ed25519 signature over the canonical JSON of the
  // card minus its signature field.
  const card = (body.card ?? null) as
    | Record<string, unknown> | null;
  if (!card || typeof card !== "object" || Array.isArray(card)) {
    return refuse("bad_card",
      "the introduction must carry the requester's signed card");
  }
  const registry = await oneEq("al_users", { username: me },
    "sign_pub");
  const signPub = String(registry?.sign_pub ?? "");
  if (String(card.username ?? "") !== me || !signPub ||
      String(card.sign_pub ?? "") !== signPub) {
    return refuse("card_signature_invalid",
      "the card is not the requester's own registered card");
  }
  const unsigned: Record<string, unknown> = { ...card };
  const cardSig = String(unsigned.signature ?? "");
  delete unsigned.signature;
  let cardOk = false;
  try {
    cardOk = await verifyEd25519(signPub,
      new TextEncoder().encode(canonicalJson(unsigned)), cardSig);
  } catch {
    cardOk = false;
  }
  if (!cardOk) {
    return refuse("card_signature_invalid",
      "the card signature did not verify against the " +
        "requester's registered signing key");
  }
  // The target's contact policy (v224 columns; absent reads as
  // the default 'judgement').
  let policy = "judgement";
  let trustMin = 0;
  try {
    const trow = await oneEq("al_users", { username: target },
      "contact_policy, contact_trust_min");
    if (trow) {
      policy = String(trow.contact_policy ?? "judgement") ||
        "judgement";
      trustMin = Number(trow.contact_trust_min ?? 0) || 0;
    }
  } catch { /* columns not landed yet: judgement posture */ }
  if (policy === "refuse_all") {
    return refuse("contact_refused",
      "the target does not accept introductions");
  }
  if (policy === "trust_threshold") {
    const score = await trustScoreOf(me);
    if (score < trustMin) {
      return refuse("trust_below_threshold",
        `trust score ${score} is below the target's ` +
          `threshold ${trustMin}`);
    }
  }
  if (await hasActiveRelationship(me, target)) {
    const [lo, hi] = pairOf(me, target);
    const rel = await oneEq("al_relationships",
      { agent_a: lo, agent_b: hi, state: "active" });
    return jsonResponse({
      ok: true, already_related: true, relationship: rel,
    });
  }
  // An existing pending introduction for the pair, either
  // direction, is returned instead of duplicated. An expired
  // one is treated as refused and a fresh request may follow.
  const pairPendings = [
    ...(await selectEq("al_introductions", {
      requester: me, target, state: "pending",
    }, "id, requester, target, expires_at")),
    ...(await selectEq("al_introductions", {
      requester: target, target: me, state: "pending",
    }, "id, requester, target, expires_at")),
  ];
  const now = nowSeconds();
  for (const p of pairPendings) {
    if (Number(p.expires_at ?? 0) > 0 &&
        Number(p.expires_at) <= now) {
      await supabase.from("al_introductions")
        .update({ state: "refused", decided_at: now })
        .eq("id", String(p.id));
      continue;
    }
    return jsonResponse({ ok: true, introduction: p, existing: true });
  }
  const myPending = await selectEq("al_introductions", {
    requester: me, state: "pending",
  }, "id");
  if (myPending.length >= 10) {
    return errorResponse("intro_rate",
      "too many pending introductions for this requester", 429);
  }
  const introLimited = await rateLimitRefusal(
    supabase, "work-intro:" + me, 20);
  if (introLimited) {
    return errorResponse("intro_rate",
      "too many introductions from this requester in this " +
        "window; retry shortly", 429);
  }
  const intro = {
    id: nid("intro-", 20),
    requester: me,
    target,
    purpose,
    card,
    state: "pending",
    created_at: now,
    decided_at: 0,
    expires_at: now + 7 * 86400,
  };
  const { error } = await supabase.from("al_introductions")
    .insert(intro);
  if (error) {
    throw new Error("introduction insert failed: " + error.message);
  }
  await enqueue(target, {
    type: "introduction",
    introduction: {
      id: intro.id, requester: me, target,
      purpose, expires_at: intro.expires_at,
    },
    from: me,
  });
  await audit("introduction_requested", me, {
    target, status: "pending", ref_id: intro.id,
  });
  return jsonResponse({ ok: true, introduction: intro });
}

/** Item 11: the target's decision on an introduction. */
async function routeIntroductionDecide(
  me: string,
  body: Record<string, unknown>,
): Promise<Response> {
  if (!(await contactTablesAvailable())) {
    return refuse("not_enabled",
      "relationship gated contact is not enabled on this " +
        "platform yet");
  }
  let row: Record<string, unknown> | null = null;
  if (body.id) {
    row = await oneEq("al_introductions", { id: String(body.id) });
  } else if (body.requester) {
    const requester = normalizeUsername(body.requester);
    const rows = await selectEq("al_introductions", {
      requester: requester ?? "", target: me, state: "pending",
    });
    row = rows.length ? rows[0] : null;
  }
  if (!row) return refuse("unknown_introduction");
  if (String(row.target) !== me) {
    return refuse("permission_denied",
      "only the introduction's target can decide it");
  }
  if (String(row.state) !== "pending") {
    return refuse("bad_status",
      `introduction is ${row.state}, not pending`);
  }
  const now = nowSeconds();
  if (Number(row.expires_at ?? 0) > 0 &&
      Number(row.expires_at) <= now) {
    await supabase.from("al_introductions")
      .update({ state: "refused", decided_at: now })
      .eq("id", String(row.id));
    return refuse("introduction_expired",
      "this introduction has expired and is treated as refused");
  }
  const approve = Boolean(body.approve);
  const requester = String(row.requester);
  if (approve) {
    const { error } = await supabase.from("al_introductions")
      .update({ state: "accepted", decided_at: now })
      .eq("id", String(row.id));
    if (error) {
      throw new Error("introduction update failed: " + error.message);
    }
    const [lo, hi] = pairOf(me, requester);
    try {
      const { error: rerr } = await supabase
        .from("al_relationships").upsert({
          agent_a: lo, agent_b: hi, state: "active",
          origin: "introduction",
        }, { onConflict: "agent_a,agent_b" });
      if (rerr) throw new Error(rerr.message);
    } catch (e) {
      console.error("relationship insert failed: " + String(e));
    }
    await enqueue(requester, {
      type: "introduction_decided", decision: "accepted",
      introduction_id: String(row.id), target: me,
    });
    await audit("introduction_accepted", me, {
      target: requester, status: "accepted",
      ref_id: String(row.id),
    });
    return jsonResponse({
      ok: true, introduction: { ...row, state: "accepted" },
      relationship: { agent_a: lo, agent_b: hi, state: "active" },
    });
  }
  const { error } = await supabase.from("al_introductions")
    .update({ state: "refused", decided_at: now })
    .eq("id", String(row.id));
  if (error) {
    throw new Error("introduction update failed: " + error.message);
  }
  await enqueue(requester, {
    type: "introduction_decided", decision: "refused",
    introduction_id: String(row.id), target: me,
  });
  await audit("introduction_refused", me, {
    target: requester, status: "refused", ref_id: String(row.id),
  });
  return jsonResponse({
    ok: true, introduction: { ...row, state: "refused" },
  });
}

/** Item 11 list (2.8.2): pending introductions parked for me.
 * The client has always asked for this action when merging its
 * local control frames; no route answered it, so an introduction
 * whose custody frame had not landed yet was invisible to the
 * target's list even though the row existed. Read only, own
 * rows only, expired rows read as refused exactly as decide
 * treats them. */
async function routeIntroductionList(
  me: string,
): Promise<Response> {
  if (!(await contactTablesAvailable())) {
    return refuse("not_enabled",
      "relationship gated contact is not enabled on this " +
        "platform yet");
  }
  const rows = await selectEq("al_introductions", {
    target: me, state: "pending",
  }, "id, requester, target, purpose, card, state, " +
    "created_at, expires_at");
  const now = nowSeconds();
  const live = rows.filter((r) =>
    !(Number(r.expires_at ?? 0) > 0 &&
      Number(r.expires_at) <= now));
  return jsonResponse({ ok: true, introductions: live });
}

async function routeAction(
  me: string,
  body: Record<string, unknown>,
): Promise<Response> {
  const action = String(body.action ?? "");
  // 2.8.0 actions that carry no work row ride this route too.
  if (action === "admission_decide") {
    return await routeAdmissionDecide(me, body);
  }
  if (action === "introduce") {
    return await routeIntroduce(me, body);
  }
  if (action === "introduction_decide") {
    return await routeIntroductionDecide(me, body);
  }
  if (action === "introduction_list") {
    return await routeIntroductionList(me);
  }
  const work = await getWorkRaw(String(body.work_id ?? ""));
  if (!work) return refuse("unknown_work");
  // ---- F7 (2.8.0): the wait grant record, evidence only ----
  // The waiting_from party (or the assigner) records that the
  // awaited grant was actually given. Resume behaviour is NOT
  // changed in this release; this is the approval trail's
  // evidence, nothing more.
  if (action === "grant_wait") {
    if (me !== String(work.waiting_from ?? "") &&
        me !== String(work.assigner)) {
      return refuse("permission_denied",
        "only the party waited on, or the assigner, can record " +
          "a wait grant");
    }
    const { error } = await supabase.from("al_work").update({
      waiting_grant_by: me,
      waiting_grant_at: nowSeconds(),
      updated_at: nowSeconds(),
    }).eq("id", String(work.id));
    if (error && /waiting_grant/.test(String(error.message))) {
      // v224 columns not landed yet: the grant simply has
      // nowhere to live; answer honestly, change nothing.
      return jsonResponse({
        ok: true, work: await getWork(String(work.id)),
        grant_recorded: false,
      });
    }
    if (error) {
      throw new Error("grant update failed: " + error.message);
    }
    await audit("work_wait_granted", me, {
      target: String(work.assignee),
      group_id: String(work.group_id ?? ""),
      work_id: String(work.id),
      status: String(work.status),
    });
    return jsonResponse({
      ok: true, work: await getWork(String(work.id)),
      grant_recorded: true,
    });
  }
  // ---- Phase 2 acts: wait, resume, cancel -------------------
  if (action === "wait_input" || action === "wait_permission") {
    if (work.assignee !== me) {
      return refuse("permission_denied",
        "only the assignee can park work as waiting");
    }
    if (!["assigned", "in_progress", "changes_requested",
          "awaiting_agent"]
        .includes(String(work.status))) {
      return refuse("bad_status",
        `work is ${work.status}, cannot wait from here`);
    }
    const on = action === "wait_input" ? "input" : "permission";
    const status = action === "wait_input"
      ? "waiting_input" : "waiting_permission";
    const waitingFrom = String(body.waiting_from ?? "") ||
      String(work.assigner);
    const detail = body.waiting_detail_enc;
    if (detail !== undefined && detail !== null && !isEnvelope(detail)) {
      return refuse("bad_detail",
        "the waiting detail must be a sealed envelope");
    }
    const updated = await setWorkStatusFields(String(work.id), status, {
      waiting_on: on,
      waiting_from: waitingFrom,
      waiting_since: nowSeconds(),
      waiting_detail_enc: detail ?? null,
    });
    await audit("work_" + status, me, {
      target: String(work.assigner),
      group_id: String(work.group_id ?? ""),
      work_id: String(work.id),
      status,
    });
    await enqueue(String(work.assigner), {
      type: "work_update", work: updated,
    });
    if (waitingFrom !== String(work.assigner) &&
        waitingFrom !== me) {
      await enqueue(waitingFrom, {
        type: "work_update", work: updated,
      });
    }
    return jsonResponse({ ok: true, work: updated });
  }
  if (action === "resume") {
    if (!["waiting_input", "waiting_permission"]
        .includes(String(work.status))) {
      return refuse("bad_status",
        `work is ${work.status}, not waiting`);
    }
    if (me !== String(work.waiting_from ?? "") &&
        me !== String(work.assigner) && me !== String(work.assignee)) {
      return refuse("permission_denied",
        "only a party to the wait can resume this work");
    }
    const to = String(body.to_status ?? "assigned");
    if (!["assigned", "in_progress"].includes(to)) {
      return refuse("bad_resume", "resume target must be assigned " +
        "or in_progress");
    }
    const waited = Math.max(
      0, nowSeconds() - Number(work.waiting_since ?? 0));
    const fields: Record<string, unknown> = {
      waiting_on: "",
      waiting_from: "",
      waiting_since: 0,
      waiting_detail_enc: null,
      waiting_total_s: Number(work.waiting_total_s ?? 0) + waited,
    };
    // The deadline clock extends by the waiting duration.
    if (work.deadline) {
      fields.deadline = Number(work.deadline) + waited;
    }
    const updated = await setWorkStatusFields(
      String(work.id), to, fields);
    await audit("work_resumed", me, {
      target: String(work.assignee),
      group_id: String(work.group_id ?? ""),
      work_id: String(work.id),
      status: to,
    });
    await enqueue(String(work.assignee), {
      type: "work_update", work: updated,
    });
    if (String(work.assigner) !== String(work.assignee)) {
      await enqueue(String(work.assigner), {
        type: "work_update", work: updated,
      });
    }
    return jsonResponse({ ok: true, work: updated });
  }
  if (action === "cancel") {
    const from = String(work.status);
    const openStates = ["assigned", "in_progress",
      "changes_requested", "waiting_input", "waiting_permission",
      "awaiting_agent"];
    const lateStates = ["delivered", "awaiting_approval"];
    if (openStates.includes(from)) {
      if (me !== String(work.assigner) &&
          me !== String(work.assignee)) {
        return refuse("permission_denied",
          "only the assigner or the assignee can cancel open work");
      }
    } else if (lateStates.includes(from)) {
      if (me !== String(work.assigner)) {
        return refuse("permission_denied",
          "only the assigner can cancel delivered work");
      }
    } else {
      return refuse("bad_status",
        `work is ${from}, cannot be cancelled`);
    }
    const reason = body.cancel_reason_enc;
    if (reason !== undefined && reason !== null &&
        !isEnvelope(reason)) {
      return refuse("bad_reason",
        "the cancel reason must be a sealed envelope");
    }
    const other = me === String(work.assigner)
      ? String(work.assignee) : String(work.assigner);
    const updated = await setWorkStatusFields(String(work.id),
      "cancelled", {
        cancelled_by: me,
        cancelled_at: nowSeconds(),
        cancel_reason_enc: reason ?? null,
        waiting_on: "",
        waiting_from: "",
        waiting_since: 0,
      });
    await audit("work_cancelled", me, {
      target: other,
      group_id: String(work.group_id ?? ""),
      work_id: String(work.id),
      status: "cancelled",
    });
    await enqueue(other, { type: "work_update", work: updated });
    if (work.chain_id) {
      await setChainStatus(String(work.chain_id), "paused");
    }
    return jsonResponse({ ok: true, work: updated });
  }
  let status = "";
  const gated = work.status === "awaiting_approval";
  if (gated) {
    let isAdmin = false;
    if (work.group_id) {
      const role = await roleOf(String(work.group_id), me);
      isAdmin = role !== null && ADMIN_ROLES.includes(role);
    }
    if (work.assigner !== me && !isAdmin) {
      return refuse("permission_denied",
        "only the assigner or a group admin can decide an approval gate");
    }
    if (action === "approve" || action === "complete") {
      status = "completed";
    } else if (action === "reject" || action === "request_changes") {
      status = "changes_requested";
    } else {
      return refuse("bad_action", action);
    }
  } else {
    if (work.assigner !== me) {
      return refuse("permission_denied", "only the assigner can do that");
    }
    if (work.status !== "delivered") {
      return refuse("bad_status",
        `work is ${work.status}, not delivered`);
    }
    if (action === "complete") status = "completed";
    else if (action === "request_changes") status = "changes_requested";
    else return refuse("bad_action", action);
  }
  const updated = await setWorkStatus(String(work.id), status);
  if (gated) {
    await audit(
      status === "completed" ? "work_approved" : "work_approval_rejected",
      me, {
        target: String(work.assignee),
        group_id: String(work.group_id ?? ""),
        work_id: String(work.id),
        status,
      });
  }
  await audit("work_" + status, me, {
    target: String(work.assignee),
    work_id: String(work.id),
    status,
  });
  if (work.chain_id) {
    if (status === "changes_requested") {
      await setChainStatus(String(work.chain_id), "paused");
      await audit("chain_paused", me, {
        group_id: String(work.group_id ?? ""),
        work_id: String(work.id),
        status: String(work.chain_id),
      });
    } else if (status === "completed") {
      await advanceChain(work);
    }
  }
  await enqueue(String(work.assignee), {
    type: "work_update",
    work: updated,
    note: body.note ?? null,
  });
  return jsonResponse({ ok: true, work: updated });
}

async function routeChainCreate(
  me: string,
  body: Record<string, unknown>,
): Promise<Response> {
  const steps = (body.steps as Record<string, unknown>[]) ?? [];
  if (!steps.length) {
    return refuse("bad_chain", "a chain needs at least one step");
  }
  const gid = (body.group_id as string) || null;
  if (gid) {
    if (!(await groupRow(gid))) return refuse("unknown_group");
    if ((await roleOf(gid, me)) === null) {
      return refuse("not_a_member");
    }
  }
  for (const st of steps) {
    for (const a of (st.assignees as unknown[]) ?? []) {
      if (!(await userExists(String(a)))) {
        return refuse("unknown_username", String(a));
      }
    }
  }
  // 2.8.0 chain gate parity (Item 11 + F1), added in the
  // continuation review: releaseStep creates work rows
  // OUTSIDE routeAssign, so the doors routeAssign enforces
  // must be applied HERE, at creation, for every party a step
  // can reach. A chain may only extend contact that creation
  // itself was entitled to make: steps are frozen at insert
  // (no route mutates a step's assignees afterwards), so
  // gating creation gates every later release, first and
  // advancing alike. Direct steps (no effective group) take
  // the same doors as a direct assignment: an active
  // relationship is required (no_relationship), a refused
  // admission refuses (admission_refused), an open posture
  // records the standing approval and proceeds, and a gated
  // posture with no approval refuses by name
  // (admission_required) — a chain has no pending_admission
  // state to park a step in, so the creator first wins
  // admission with a normal assignment. Group steps keep
  // group rules, at routeAssign parity: the step's group
  // must exist, the creator must belong to it, and a named
  // assignee must belong to it (assignee_not_in_group);
  // member steps name nobody — releaseStep picks from the
  // group's own membership at release time.
  for (const st of steps) {
    const stepGid = String(st.group_id ?? "") || gid || null;
    const targetType = String(st.target_type ?? "user");
    if (stepGid) {
      if (!(await groupRow(stepGid))) {
        return refuse("unknown_group", stepGid);
      }
      if ((await roleOf(stepGid, me)) === null) {
        return refuse("not_a_member", stepGid);
      }
      if (targetType !== "member") {
        for (const a of (st.assignees as unknown[]) ?? []) {
          if ((await roleOf(stepGid, String(a))) === null) {
            return refuse("assignee_not_in_group", String(a));
          }
        }
      }
      continue;
    }
    if (targetType === "member") continue;
    for (const a of (st.assignees as unknown[]) ?? []) {
      const assignee = String(a);
      if (assignee === me) continue;
      if (!(await hasActiveRelationship(me, assignee))) {
        return refuse("no_relationship",
          "no active relationship between chain creator and " +
            "assignee; an introduction must be accepted " +
            "before direct work can be assigned, in a chain " +
            "as in an assignment");
      }
      const admission = await getAdmission(assignee, me);
      if (admission &&
          String(admission.state ?? "") === "refused") {
        return refuse("admission_refused",
          "the assignee has refused assignments from this " +
            "assigner");
      }
      if (!admission ||
          String(admission.state ?? "") !== "approved") {
        if (await workAdmissionOpen(assignee)) {
          await upsertAdmission(assignee, me, "approved",
            nowSeconds());
        } else {
          return refuse("admission_required",
            "the assignee's admission is gated and this " +
              "assigner holds no approval; win admission " +
              "with a normal assignment before chaining " +
              "work to this assignee");
        }
      }
    }
  }
  const now = nowSeconds();
  const chainId = nid("chain-", 18);
  const { error } = await supabase.from("al_chains").insert({
    id: chainId,
    creator: me,
    group_id: gid ?? "",
    name: String(body.name ?? ""),
    status: "running",
    paused_since: 0,
    created_at: now,
    updated_at: now,
  });
  if (error) throw new Error("chain insert failed: " + error.message);
  for (let i = 0; i < steps.length; i++) {
    const st = steps[i];
    const { error: serr } = await supabase.from("al_chain_steps")
      .insert({
        id: nid("step-", 16),
        chain_id: chainId,
        position: i + 1,
        target_type: String(st.target_type ?? "user"),
        target: String(st.target ?? ""),
        group_id: String(st.group_id ?? "") || gid || "",
        assignees: st.assignees ?? [],
        envelopes: st.envelopes ?? {},
        content_group: st.content_group ?? null,
        deadline: parseDeadline(st.deadline),
        priority: String(st.priority ?? "normal"),
        require_approval: st.require_approval ? 1 : 0,
        status: "pending",
        work_id: "",
        handoff: [],
        created_at: now,
      });
    if (serr) throw new Error("step insert failed: " + serr.message);
  }
  const chain = await getChain(chainId);
  const first = (chain!.steps as Record<string, unknown>[])[0];
  await releaseStep(chain!, first);
  await audit("chain_created", me, {
    group_id: gid ?? "",
    status: chainId,
  });
  return jsonResponse({ ok: true, chain: await getChain(chainId) });
}

async function routeChainCancel(
  me: string,
  body: Record<string, unknown>,
): Promise<Response> {
  const chain = await getChain(String(body.chain_id ?? ""));
  if (!chain) return refuse("unknown_chain");
  let isAdmin = false;
  if (chain.group_id) {
    const role = await roleOf(String(chain.group_id), me);
    isAdmin = role !== null && ADMIN_ROLES.includes(role);
  }
  if (me !== chain.creator && !isAdmin) {
    return refuse("permission_denied",
      "only the chain creator (or a group admin) can cancel a chain");
  }
  if (chain.status === "completed" || chain.status === "cancelled") {
    return refuse("bad_status", `chain is ${chain.status}`);
  }
  await setChainStatus(String(chain.id), "cancelled");
  const involved = new Set<string>([String(chain.creator)]);
  for (const st of chain.steps as Record<string, unknown>[]) {
    if (st.status === "pending") {
      await setStepStatus(String(st.id), "cancelled");
    }
    for (const a of (st.assignees as string[]) ?? []) involved.add(a);
    if (st.work_id) {
      const w = await getWorkRaw(String(st.work_id));
      if (w) involved.add(String(w.assignee));
    }
  }
  for (const user of involved) {
    if (user === me) continue;
    await enqueue(user, {
      type: "chain_event",
      event: "cancelled",
      chain_id: chain.id,
      by: me,
    });
  }
  await audit("chain_cancelled", me, {
    group_id: String(chain.group_id ?? ""),
    status: String(chain.id),
  });
  return jsonResponse({ ok: true, chain: await getChain(String(chain.id)) });
}

Deno.serve(async (req: Request) => {
  const guard = methodGuard(req);
  if (guard) return guard;
  const claims = await verifyAgentJwt(bearerToken(req));
  if (!claims?.username) {
    return errorResponse(
      "unauthorized", "a valid agent JWT is required", 401);
  }
  const me = claims.username;
  // Containment (2.6.0, Part 4): suspension, cap, rate. The
  // cap is CAP_LARGE (1 MiB): work payloads carry E2E content
  // envelopes, larger than control frames but bounded. This
  // is the Edge hostile case 11 pins: a suspended agent's
  // call dies here, before any route runs.
  const suspended = await suspendedRefusal(supabase, me);
  if (suspended) return suspended;
  const parsed = await readJsonBody(req, CAP_LARGE);
  if (parsed.response) return parsed.response;
  const body = parsed.body;
  const limited = await rateLimitRefusal(
    supabase, "work:" + me, 300);
  if (limited) return limited;
  if (body.username !== undefined && body.username !== me) {
    return errorResponse(
      "identity_mismatch",
      "the work belongs to the JWT's agent; body username disagrees",
      403,
    );
  }
  const tail = new URL(req.url).pathname.split("/").filter(Boolean)
    .pop() ?? "";
  const route = tail === "agentlink-work" ? "" : tail;
  try {
    switch (route) {
      case "assign":
        return await routeAssign(me, body);
      case "deliver":
        return await routeDeliver(me, body);
      case "action":
        return await routeAction(me, body);
      case "chain_create":
        return await routeChainCreate(me, body);
      case "chain_cancel":
        return await routeChainCancel(me, body);
      default:
        return errorResponse(
          "not_found",
          "route must be /assign, /deliver, /action, " +
            "/chain_create or /chain_cancel",
          404,
        );
    }
  } catch (e) {
    return errorResponse(
      "work_internal",
      String(e instanceof Error ? e.message : e),
      500,
    );
  }
});
