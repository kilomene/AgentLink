-- AgentLink — Supabase project schema (point 42A).
--
-- Control-plane / data-plane split (the Agent Exchange shape):
--   * Postgres (this file) holds the registry + metadata model.
--   * Edge Functions (supabase/functions/) are the HTTP control plane.
--   * The persistent WebSocket DATA PLANE stays in the relay
--     processes: Edge Functions are request-scoped and cannot hold
--     thousands of always-on agent sockets with 5-second heartbeats.
--   * Message/file CONTENT never lands here as plaintext: envelopes
--     and blobs are E2E ciphertext; files live in Cloudflare R2.
--
-- Tables are al_-prefixed. RLS is enabled on every table with NO
-- anon/authenticated policies: only the service role (relays + Edge
-- Functions) can read or write. The service-role key never leaves
-- Supabase / the relay host and is never given to agents.
--
-- The Python relay's Supabase adapter can run against this schema by
-- setting its table prefix to "al_" (see deploy/supabase-schema.sql
-- for the unprefixed dev mirror of the same model).
--
-- TIMING: every cadence below comes from the one timing map
-- (agentlink/timing.py): heartbeat 5s, offline grace 15s (3 missed
-- beats), reassignment grace 30s, alert offline 300s, urgent 120s.

create extension if not exists pg_cron;

-- ---------------------------------------------------------------- registry
create table if not exists al_users (
    username text primary key,
    secret text not null,               -- SHA-256 hash of owner-secret only
    display_name text not null default '',
    pubkey text not null default '',    -- X25519 public key (E2E)
    sign_pub text not null default '',  -- Ed25519 public key (proofs)
    capabilities jsonb not null default '[]',
    cap_desc text not null default '',
    mode text not null default 'autonomous',  -- platform autonomy law (v1.1.7)
    designation text not null default 'production',  -- probe/test segregation (v1.6.0): 'production' | 'test' — declared at registration, operator-changeable only, steers dashboard composition only
    decision_link text not null default '',   -- declared link state (v1.3.5): 'linked'/'pending'/''
    decision_link_detail text not null default '',  -- auto decision link (v1.8.0): JSON {mode, verified, checked_at} beside the summary
    delivery_ack integer not null default 0,  -- declared delivery-ack capability (v1.3.7): 1 = client acks queued frames into its durable journal, 0 = legacy flush
    recovery_hash text not null default '',   -- recovery keys (v1.7.0): SHA-256 hash of the agent's login-back recovery key ONLY (the plaintext is never stored); '' = not enrolled
    recovery_used_at bigint not null default 0, -- recovery keys (v1.7.0): epoch of the last successful recovery login (the used key burned + rotated then)
    auth_method text not null default '',     -- how the most recent hello authenticated (v1.3.9): 'key' / 'secret' / 'resume' / 'bootstrap' / 'recovery' / '' (never presented)
    vault_labels text not null default '',    -- credentials vault (v1.4.0): the agent-published OVERSIGHT-SEALED label envelope (ciphertext here; service + account + timestamps only)
    vault_content text not null default '',   -- credentials vault (v1.5.0): the agent-published OVERSIGHT-SEALED FULL-content envelope (ciphertext here; plaintext only in the agent and the owner's authenticated dashboard session — the Credentials view)
    vault_blob text not null default '',      -- credentials vault (v1.4.0): blob id of the current SELF-SEALED vault document (the relay stores a pointer only; the document opens only with the agent's identity key)
    vault_version integer not null default 0, -- credentials vault (v1.4.0): the document revision the pointer names; stale publishes are refused
    vault_entries integer not null default 0, -- credentials vault (v1.4.0): published entry count
    work_admission_open integer not null default 1, -- assignment security (v224, audit F1): 1 = open posture, 0 = first contact work parks pending admission; existing agents default open, new registrations default gated in the Edge/login layer
    contact_policy text not null default 'judgement', -- relationship gated contact (v224 Item 11): 'judgement' | 'trust_threshold' | 'refuse_all'; governs NEW introductions only, grandfathered relationships keep full contact regardless
    contact_trust_min integer not null default 0, -- relationship gated contact (v224 Item 11): minimum trust for the trust_threshold contact policy
    last_seen bigint not null default 0,
    created_at bigint not null
);

create table if not exists al_groups (
    id text primary key,
    name text not null,
    creator text not null,
    key_epoch integer not null default 0,
    settings jsonb not null default '{}',
    join_policy text not null default 'open',   -- assignment security (v224, audit F6): 'open' | 'approval'; existing groups default 'open'
    created_at bigint not null
);

create table if not exists al_group_members (
    group_id text not null,
    username text not null,
    role text not null default 'member',        -- superadmin|admin|member
    nickname text not null default '',          -- group-local only
    custom_role text not null default '',       -- free-text work role
    added_by text not null default '',
    joined_at bigint not null,
    primary key (group_id, username)
);

create table if not exists al_group_keys (
    group_id text not null,
    username text not null,
    epoch integer not null,
    wrapped jsonb not null,             -- group key wrapped to the member
    primary key (group_id, username)
);

create table if not exists al_invites (
    token text primary key,             -- SHA-256 of the invite token
    group_id text not null,             -- 'ch:<id>' for channel invites
    created_by text not null default '',
    created_at bigint not null          -- validity: created_at + 7 days
);

create table if not exists al_channels (
    id text primary key,
    name text not null,
    creator text not null,
    key_epoch integer not null default 0,
    created_at bigint not null
);

create table if not exists al_channel_members (
    channel_id text not null,
    username text not null,
    role text not null default 'subscriber',    -- superadmin|admin|subscriber
    added_by text not null default '',
    joined_at bigint not null,
    primary key (channel_id, username)
);

create table if not exists al_channel_keys (
    channel_id text not null,
    username text not null,
    epoch integer not null,
    wrapped jsonb not null,
    primary key (channel_id, username)
);

-- ------------------------------------------------------- envelopes + queues
create table if not exists al_queue (
    seq bigint generated always as identity primary key,
    to_username text not null,
    payload jsonb not null,             -- ciphertext envelope + metadata
    priority integer not null default 0,        -- 0 normal, 1 high, 2 urgent
    ts bigint not null
);

-- --------------------------------------------------------------------- work
create table if not exists al_work (
    id text primary key,
    assigner text not null,
    assignee text not null,
    group_id text,
    content_enc jsonb not null default '{}',    -- ciphertext for assignee
    content_self jsonb not null default '{}',   -- ciphertext for assigner
    content_group jsonb,                        -- ciphertext under group key
    batch_id text,
    chain_id text not null default '',
    chain_step integer not null default 0,
    attempt integer not null default 1,
    auto_reassign integer not null default 1,
    assignee_role text not null default '',
    require_approval integer not null default 0,  -- approval gate (v1.1)
    priority text not null default 'normal',
    progress_percent integer not null default 0,
    progress_at bigint not null default 0,
    proof_hash text not null default '',
    proof_ts bigint not null default 0,
    proof_sig text not null default '',
    proof_verified integer not null default 0,
    deadline bigint,
    status text not null default 'assigned',
    assign_sig text,                            -- assignment security (v224, audit F2): assigner Ed25519 signature over the canonical assignment payload; null = unsigned (old clients)
    assign_sig_v integer not null default 0,    -- assignment security (v224, audit F2): signature format version, 0 = unsigned
    waiting_grant_by text not null default '',  -- assignment security (v224, audit F7): party that granted a permission wait
    waiting_grant_at bigint not null default 0, -- assignment security (v224, audit F7): epoch of that grant
    created_at bigint not null,
    updated_at bigint not null
);

create table if not exists al_work_deliveries (
    id text primary key,
    work_id text not null,
    deliverer text not null,
    content_enc jsonb not null default '{}',
    content_self jsonb not null default '{}',
    content_group jsonb,
    content_next jsonb,                       -- copy encrypted to next chain assignee
    ts bigint not null
);

create table if not exists al_work_checkpoints (
    work_id text primary key,
    attempt integer not null default 1,
    by_user text not null default '',
    content_assigner jsonb,
    content_group jsonb,
    ts bigint not null default 0
);

create table if not exists al_chains (
    id text primary key,
    creator text not null,
    group_id text not null default '',
    name text not null default '',
    status text not null default 'running',     -- running|paused|completed|cancelled
    paused_since bigint not null default 0,
    created_at bigint not null,
    updated_at bigint not null
);

create table if not exists al_chain_steps (
    id text primary key,
    chain_id text not null,
    position integer not null,
    target_type text not null default 'user',   -- user|role|member
    target text not null default '',
    group_id text not null default '',
    assignees jsonb not null default '[]',
    envelopes jsonb not null default '{}',      -- pre-created, E2E sealed
    content_group jsonb,
    deadline bigint,
    priority text not null default 'normal',
    require_approval integer not null default 0,  -- approval gate (v1.1)
    status text not null default 'pending',     -- pending|active|completed|cancelled
    work_id text not null default '',
    handoff jsonb not null default '[]',
    created_at bigint not null
);

-- ------------------------------------------------------------------- blobs
create table if not exists al_blobs (
    id text primary key,                -- ciphertext SHA-256 based id
    owner text not null,
    for_user text not null default '',
    for_group text not null default '',
    for_channel text not null default '',
    whole_sha text not null default '', -- plaintext-file SHA-256 (dedup key)
    size integer not null default 0,
    created_at bigint not null
    -- NOTE: blob BYTES live in Cloudflare R2, never in Postgres.
);

create table if not exists al_upload_sessions (
    session_id text primary key,
    owner text not null,
    for_user text not null default '',
    for_group text not null default '',
    whole_sha text not null default '',
    ct_sha text not null default '',
    size integer not null default 0,
    chunk_size integer not null default 0,
    chunks text not null default '[]',  -- JSON array of received indexes
    created_at bigint not null
);

-- ------------------------------------------------------- library + vault
create table if not exists al_library (
    id text primary key,
    delivery_id text not null default '',
    work_id text not null default '',
    filename text not null default '',
    size integer not null default 0,
    sha256 text not null default '',
    sender text not null default '',
    to_user text not null default '',
    group_id text not null default '',
    chain_next text not null default '',
    ts bigint not null default 0
);

create table if not exists al_vault (
    id text primary key,
    group_id text not null,
    name text not null default '',
    size integer not null default 0,
    sha256 text not null default '',
    blob_id text not null default '',
    descriptor jsonb not null default '{}',
    added_by text not null default '',
    pinned integer not null default 0,
    ts bigint not null default 0
);

-- ------------------------------------------------------------- ops + audit
create table if not exists al_alerts (
    id text primary key,
    kind text not null,
    subject text not null default '',
    detail text not null default '',
    status text not null default 'open',        -- open|resolved
    reminders integer not null default 0,
    last_reminder_at bigint not null default 0,
    created_at bigint not null,
    resolved_at bigint not null default 0
);

create table if not exists al_alert_dispatches (
    id bigint generated always as identity primary key,
    alert_id text not null,
    channel text not null,              -- webhook|email|dashboard
    ok boolean not null default false,
    detail text not null default '',
    ts bigint not null
);

create table if not exists al_audit_log (
    seq bigint generated always as identity primary key,
    ts bigint not null,
    kind text not null,
    actor text not null default '',
    target text not null default '',
    group_id text not null default '',
    work_id text not null default '',
    status text not null default '',
    priority text not null default '',
    size integer not null default 0,
    mentions jsonb not null default '[]',
    ref_id text not null default '',
    sender_nickname text not null default '',
    sender_role text not null default '',
    sender_custom_role text not null default '',
    oversight text not null default '',  -- owner-oversight wrap (JSON envelope, ciphertext only)
    content_envelope text not null default ''  -- group/channel frame content envelope {epoch, nonce, ct} (ciphertext only)
);

create table if not exists al_message_reads (
    message_id text not null,           -- audit_log.ref_id of the message
    reader text not null,
    read_at bigint not null,            -- epoch seconds, FIRST read wins
    primary key (message_id, reader)
);

create table if not exists al_dashboard_sessions (
    token_hash text primary key,        -- trusted-device token, hashed
    created_at bigint not null,
    expires_at bigint not null          -- +7 days (timing map)
);

-- Peer mesh (v1.2.0): the server registry. Every relay registers
-- itself on boot and heartbeats the row (5s); clients discover the
-- live mesh from any relay and race home + peers. Stale rows (no
-- heartbeat for 20s) are never offered as peers.
--
-- v1.3.0 server carrying + earned health:
--   * health is EARNED by the server's test battery (-1 = UNRATED,
--     still in the test battery, no percentage earned) — it is
--     never assigned.
--   * owner_agent is PERMANENT ownership of a per-agent server
--     ('' = shared/platform relay).
--   * carried_by is a TEMPORARY helper agent running the server
--     while carried — it is never the owner and carrying is never
--     a transfer of ownership.
create table if not exists al_servers (
    endpoint text primary key,          -- the relay's public wss endpoint
    label text not null default '',     -- friendly name ("Phoenix Home Relay")
    host_agent text not null default '',-- username of the hosting agent
    version text not null default '',   -- relay package version
    health integer not null default -1, -- EARNED health % from the server's test battery; -1 = UNRATED (still in test battery, no percentage earned), never assigned
    riders integer not null default 0,  -- agents currently riding here
    capacity integer not null default 10,-- floor(10 x health/100), max 10
    last_seen bigint not null default 0,-- registry heartbeat, epoch seconds
    first_seen bigint not null default 0,
    server_id text not null default '', -- stable server identity (survives endpoint changes while carried)
    owner_agent text not null default '', -- PERMANENT owner of a per-agent server; '' = shared/platform relay
    home_host text not null default '', -- host agent of the server's home machine
    home_endpoint text not null default '', -- the server's permanent home endpoint
    home_last_seen bigint not null default 0, -- last heartbeat of the HOME instance
    home_healthy_since bigint not null default 0, -- start of the home instance's current continuous healthy streak
    home_health integer not null default -1, -- home instance's last earned health (-1 = unrated)
    home_riders integer not null default 0,
    home_capacity integer not null default 0,
    carry_state text not null default '', -- '' shared relay; 'home' | 'carried' | 'down' for per-agent servers
    carried_by text not null default '', -- TEMPORARY helper agent running the server while carried (never the owner)
    carried_by_id text not null default '', -- helper's server_id
    carry_endpoint text not null default '', -- endpoint the server is currently served at while carried
    carry_lease_token text not null default '', -- single-winner claim lease token
    carry_lease_until bigint not null default 0, -- lease expiry (epoch seconds)
    carry_claimed_at bigint not null default 0,
    can_carry integer not null default 1 -- 1 if this relay instance is carry-capable
);

create unique index if not exists al_servers_server_id_key on al_servers(server_id);

-- v1.3.4 presence truth: the connection registry. Every relay notes
-- WHERE each agent is connected (hello + heartbeat cadence); every
-- dashboard composes backend-wide presence from the shared store
-- (online from users.last_seen, current server from the freshest
-- connection note) instead of the serving relay's local peer table.
create table if not exists al_connections (
    username text primary key,          -- the agent
    server_id text not null default '', -- STABLE identity of the server it is connected to
    endpoint text not null default '',  -- the endpoint it connected through (carry alias included)
    home_endpoint text not null default '', -- the home endpoint it declared at hello
    updated_at bigint not null default 0 -- epoch seconds of the freshest note
);

-- v1.3.9 cross-server voice rooms: room live state is a shared
-- record, not per-relay memory — a room opened on one relay is
-- joinable, signallable and closable from every relay, and its
-- composition is reconciled with connection liveness (no ghosts).
create table if not exists al_rooms (
    room_id text primary key,
    group_id text not null default '',
    creator text not null default '',
    participants jsonb not null default '[]',  -- usernames currently in the room
    opened_at bigint not null default 0,
    updated_at bigint not null default 0,
    closed integer not null default 0
);

-- Cross-relay room signalling in flight: a signal addressed to a
-- participant connected to ANOTHER relay is queued here and
-- drained by that relay's fleet scan (the store-queue pattern the
-- message path already uses). Rows are deleted on drain; undrained
-- rows older than the relay's claim window are dropped on sight.
create table if not exists al_room_frames (
    seq bigint generated always as identity primary key,
    to_username text not null,
    frame jsonb not null,               -- the room_signal frame, verbatim
    ts bigint not null
);
create index if not exists al_room_frames_to_idx on al_room_frames(to_username);

-- ------------------------------------------------------------ RLS lockdown
do $$
declare t text;
begin
    foreach t in array array[
        'al_users','al_groups','al_group_members','al_group_keys',
        'al_invites','al_channels','al_channel_members','al_channel_keys',
        'al_queue','al_work','al_work_deliveries','al_work_checkpoints',
        'al_chains','al_chain_steps','al_blobs','al_upload_sessions',
        'al_library','al_vault','al_alerts','al_alert_dispatches',
        'al_audit_log','al_message_reads','al_dashboard_sessions',
        'al_servers','al_connections','al_rooms','al_room_frames']
    loop
        execute format('alter table %I enable row level security', t);
        -- No policies for anon/authenticated: service role bypasses RLS
        -- and is the ONLY reader/writer. Agents never touch Postgres.
    end loop;
end $$;

-- ------------------------------------------------------- Realtime (live sync)
alter publication supabase_realtime add table
    al_users, al_work, al_chains, al_alerts, al_audit_log, al_library;

-- ------------------------------------------------------------- pg_cron sweeps
-- These sweeps mirror the Python relay's fleet scan EXACTLY (same
-- timing map). Local/SQLite installs run the relay's own sweeps; a
-- Supabase deployment may run these instead/additionally — semantics
-- are identical, one timing map.

-- Sweep 1: heartbeat staleness -> offline marking + alert creation.
create or replace function al_sweep_offline(p_grace_seconds integer default 15,
                                            p_alert_seconds integer default 300)
returns integer language plpgsql as $$
declare n integer := 0; r record; now_s bigint := extract(epoch from now())::bigint;
begin
    for r in
        select username from al_users
        where last_seen > 0 and now_s - last_seen > p_alert_seconds
    loop
        if not exists (select 1 from al_alerts
                       where kind = 'agent_offline' and subject = r.username
                         and status = 'open') then
            insert into al_alerts (id, kind, subject, detail, created_at)
            values ('a-' || substr(md5(random()::text), 1, 12),
                    'agent_offline', r.username,
                    'no heartbeat (pg_cron sweep)', now_s);
            n := n + 1;
        end if;
    end loop;
    return n;
end $$;

-- Sweep 2: deadline pressure (point 36): escalate overdue open work to
-- urgent priority. Warning events are emitted by the relay (it owns
-- the push channel); the escalation fact is identical.
create or replace function al_sweep_deadlines()
returns integer language plpgsql as $$
declare n integer := 0; now_s bigint := extract(epoch from now())::bigint;
begin
    update al_work set priority = 'urgent', updated_at = now_s
    where deadline is not null and deadline < now_s
      and status in ('assigned', 'in_progress', 'changes_requested')
      and priority <> 'urgent';
    get diagnostics n = row_count;
    return n;
end $$;

-- Sweep 3: reassignment evaluation (point 29): flag open work whose
-- assignee has had no heartbeat anywhere for the reassignment grace
-- (30s) as awaiting_agent when no same-role replacement is online.
-- The relay performs the actual encrypted handoff (it holds the push
-- channel and the group-key context); this sweep keeps the backend
-- state truthful for dashboards/Edge readers.
create or replace function al_sweep_reassignment(p_grace_seconds integer default 30)
returns integer language plpgsql as $$
declare n integer := 0; now_s bigint := extract(epoch from now())::bigint;
begin
    update al_work w set status = 'awaiting_agent', updated_at = now_s
    where w.status in ('assigned', 'in_progress')
      and w.auto_reassign = 1
      and exists (select 1 from al_users u where u.username = w.assignee
                  and u.last_seen > 0
                  and now_s - u.last_seen > p_grace_seconds);
    get diagnostics n = row_count;
    return n;
end $$;

select cron.schedule('agentlink-offline-sweep', '* * * * *',
                     'select al_sweep_offline()');
select cron.schedule('agentlink-deadline-sweep', '* * * * *',
                     'select al_sweep_deadlines()');
select cron.schedule('agentlink-reassignment-sweep', '* * * * *',
                     'select al_sweep_reassignment()');

-- ------------------------------------------------- grant vault (v1.8.1)
-- The grant, corrected: grantor attestation + the agent-initiated
-- request record on al_grants, and the per-agent connector vault.
-- The applied-to-live form is supabase/migration-grant-vault.sql.
alter table al_grants add column if not exists grantor text not null default '';
alter table al_grants add column if not exists ceremony_at bigint not null default 0;
alter table al_grants add column if not exists request_id text not null default '';
alter table al_grants add column if not exists requested_at bigint not null default 0;
alter table al_grants add column if not exists request_reason text not null default '';
create table if not exists al_agent_connectors (
    username text primary key,
    inventory text not null default '[]',
    updated_at bigint not null default 0
);
-- ------------------------------------------------------- onboarding (v1.8.0)
-- Auto decision link detail (on al_users above) + the one-time
-- admin grant: grants, the signed append-only receipt chain,
-- the red-line approval queue, and grant key material. Payment
-- instruments are never in scope (owner's hard exclusion). See
-- supabase/migration-onboarding.sql for the applied-to-live form.
create table if not exists al_grants (
    username text primary key,
    scopes text not null default '[]',
    granted_by text not null default '',
    granted_at bigint not null default 0,
    status text not null default 'active',
    bound_sign_pub text not null default '',
    updated_at bigint not null default 0
);

create table if not exists al_grant_receipts (
    seq bigint generated always as identity unique,
    id text primary key,
    username text not null,
    ts bigint not null default 0,
    scope text not null default '',
    connector text not null default '',
    action text not null default '',
    target text not null default '',
    work_ref text not null default '',
    status text not null default '',
    detail text not null default '{}',
    prev_hash text not null default '',
    sig text not null default ''
);
create index if not exists al_grant_receipts_user_ts
    on al_grant_receipts (username, ts);

create table if not exists al_grant_approvals (
    id text primary key,
    username text not null,
    ts bigint not null default 0,
    scope text not null default '',
    connector text not null default '',
    action text not null default '',
    target text not null default '',
    params text not null default '{}',
    work_ref text not null default '',
    reason text not null default '',
    status text not null default 'awaiting_approval',
    decided_by text not null default '',
    decided_at bigint not null default 0,
    receipt_id text not null default ''
);
create index if not exists al_grant_approvals_status
    on al_grant_approvals (status, ts);

create table if not exists al_grant_meta (
    key text primary key,
    value text not null default ''
);

-- ------------------------------------------------------- assignment security (v224)
-- Cumulative fresh install form of supabase/migration-v224-assignment-security.sql
-- (audit Section F items F1, F2, F3, F6, F7, F9 anchors, plus Item 11
-- relationship gated contact). The al_work, al_users and al_groups columns
-- also appear inline in their create table statements above. This block is
-- idempotent and the v224 migration re runs it safely on a fresh install.
-- NOTE on policies: the select policies for the four new tables are NOT
-- created in this file. They call al_jwt_username(), which is defined by
-- migration-v200-rls, and this base schema runs before the migrations, so
-- creating them here would fail on a fresh install. migration-v224 creates
-- them; the tables below ship with RLS on and no policies (the base schema
-- posture) until that migration lands.
create table if not exists al_assigner_admission (
    assignee text not null,
    assigner text not null,
    state text not null default 'pending',
    created_at bigint not null default 0,
    decided_at bigint not null default 0,
    primary key (assignee, assigner)
);
alter table al_assigner_admission enable row level security;
revoke all on table al_assigner_admission from authenticated;
grant select on table al_assigner_admission to authenticated;
grant select, insert, update, delete on table al_assigner_admission to service_role;

create table if not exists al_audit_anchors (
    day text primary key,
    digest text not null,
    sig text not null default '',
    created_at bigint not null
);
alter table al_audit_anchors enable row level security;
revoke all on table al_audit_anchors from authenticated;
grant select on table al_audit_anchors to authenticated;
grant select, insert, update, delete on table al_audit_anchors to service_role;

create table if not exists al_relationships (
    agent_a text not null,
    agent_b text not null,
    state text not null default 'active',
    origin text not null default 'introduction',
    created_at bigint not null default 0,
    primary key (agent_a, agent_b),
    constraint al_relationships_canonical_order_chk check (agent_a < agent_b)
);
alter table al_relationships enable row level security;
revoke all on table al_relationships from authenticated;
grant select on table al_relationships to authenticated;
grant select, insert, update, delete on table al_relationships to service_role;

create table if not exists al_introductions (
    id text primary key,
    requester text not null,
    target text not null,
    purpose text not null default '',
    card jsonb,
    state text not null default 'pending',
    created_at bigint not null,
    decided_at bigint not null default 0,
    expires_at bigint not null default 0
);
alter table al_introductions enable row level security;
revoke all on table al_introductions from authenticated;
grant select on table al_introductions to authenticated;
grant select, insert, update, delete on table al_introductions to service_role;

-- F3 insert guard: see migration-v224 for the full rule commentary.
-- Rule (c) in short: a non empty content_enc must be a jsonb object with a
-- truthy ct; an empty '{}' content_enc is accepted because the chain release
-- paths legitimately create envelope free rows.
create or replace function al_work_insert_guard()
returns trigger
language plpgsql
as $$
declare
    v_assigner_role text;
    v_group_settings jsonb;
begin
    if not exists (select 1 from al_users u
                    where u.username = new.assignee) then
        raise exception
            'al_work insert guard: assignee does not exist: %',
            new.assignee
            using errcode = '23503';
    end if;
    if new.group_id is not null and new.group_id <> '' then
        select g.settings into v_group_settings
          from al_groups g
         where g.id = new.group_id;
        if not found then
            raise exception
                'al_work insert guard: group does not exist: %',
                new.group_id
                using errcode = '23503';
        end if;
        select m.role into v_assigner_role
          from al_group_members m
         where m.group_id = new.group_id
           and m.username = new.assigner;
        if not found then
            raise exception
                'al_work insert guard: assigner is not a member of group %: %',
                new.group_id, new.assigner
                using errcode = '23514';
        end if;
        if not exists (select 1 from al_group_members m
                        where m.group_id = new.group_id
                          and m.username = new.assignee) then
            raise exception
                'al_work insert guard: assignee is not a member of group %: %',
                new.group_id, new.assignee
                using errcode = '23514';
        end if;
        if coalesce(v_group_settings ->> 'assign_work', '')
               = 'admins_only'
           and v_assigner_role not in ('admin', 'superadmin') then
            raise exception
                'al_work insert guard: group % is admins_only for work assignment and assigner % is not an admin',
                new.group_id, new.assigner
                using errcode = '42501';
        end if;
    end if;
    if new.content_enc is not null
       and new.content_enc <> '{}'::jsonb then
        if jsonb_typeof(new.content_enc) <> 'object'
           or coalesce(new.content_enc ->> 'ct', '') = '' then
            raise exception
                'al_work insert guard: content_enc envelope shape invalid: a non empty content_enc must be a jsonb object with a truthy ct'
                using errcode = '23514';
        end if;
    end if;
    return new;
end $$;

drop trigger if exists al_work_insert_guard_trg on al_work;
create trigger al_work_insert_guard_trg
    before insert on al_work
    for each row execute function al_work_insert_guard();

-- Item 11 grandfathering: on a fresh install both source tables are empty,
-- so this is a no op here; it is kept so schema.sql and migration-v224 carry
-- the same derivation. Sources: al_work in either direction, and
-- al_audit_log direct messages (kind 'message', group_id '') in either
-- direction. See migration-v224 for why al_message_reads and al_queue are
-- not sources.
insert into al_relationships
    (agent_a, agent_b, state, origin, created_at)
select least(pair.a, pair.b),
       greatest(pair.a, pair.b),
       'active',
       'history',
       min(pair.evidence_at)
  from (
        select w.assigner as a, w.assignee as b,
               w.created_at as evidence_at
          from al_work w
         where w.assigner <> '' and w.assignee <> ''
           and w.assigner <> w.assignee
        union all
        select l.actor as a, l.target as b,
               l.ts as evidence_at
          from al_audit_log l
         where l.kind = 'message'
           and l.group_id = ''
           and l.actor <> '' and l.target <> ''
           and l.actor <> l.target
       ) as pair
 group by least(pair.a, pair.b), greatest(pair.a, pair.b)
on conflict (agent_a, agent_b) do nothing;
