-- ============================================================
-- migration-v224 - ASSIGNMENT SECURITY (AgentLink 2.8.0).
-- Implements Section F items F1, F2, F3, F6, F7 and F9 (audit
-- anchor part only) of the work assignment security audit
-- (drill-evidence/v270/a2a-security-audit.md), plus Item 11,
-- relationship gated contact (owner ruling, appended below).
--
-- ADDITIVE ONLY: no column is dropped, no existing column or
-- policy is altered, no existing row is rewritten except by
-- the grandfathering insert in Item 11, which only adds new
-- rows to a new table. Every statement is idempotent where
-- the grammar allows (IF NOT EXISTS, CREATE OR REPLACE, and
-- drop policy if exists before create policy, following the
-- pattern of migration-v200-rls, v221 and v223).
--
-- Times follow the tree convention: bigint epoch seconds.
-- ============================================================

-- ------------------------------------------------------------
-- F1. Assigner admission (audit F1, closes C1)
-- One row per (assignee, assigner) pair. state is 'pending',
-- 'approved' or 'refused'. Rows are written by the platform
-- (the work Edge function, service role) only; either party
-- may read its own rows. No insert, update or delete policy
-- exists for authenticated, mirroring the platform written
-- tables in v221 and v223 (RLS on, writes stay service role).
-- ------------------------------------------------------------
create table if not exists public.al_assigner_admission (
    assignee   text not null,
    assigner   text not null,
    state      text not null default 'pending',
    created_at bigint not null default 0,
    decided_at bigint not null default 0,
    primary key (assignee, assigner)
);

alter table public.al_assigner_admission
    enable row level security;

revoke all on table public.al_assigner_admission from authenticated;
grant select on table public.al_assigner_admission to authenticated;
grant select, insert, update, delete
    on table public.al_assigner_admission to service_role;

drop policy if exists al_assigner_admission_select_party
    on public.al_assigner_admission;
create policy al_assigner_admission_select_party
    on public.al_assigner_admission
    for select to authenticated
    using (assignee = public.al_jwt_username()
           or assigner = public.al_jwt_username());

-- F1 profile flag: 1 means the agent keeps the open posture
-- (any admitted by default assignment flow, exactly as today);
-- 0 means first contact work from a new assigner parks in
-- pending_admission until approved. Existing agents default
-- to 1 (open) at migration time, per audit F1. NOTE: this
-- column default governs existing rows only. New registrations
-- defaulting to gated is handled by the Edge and login layer,
-- not by this migration, so the column default stays 1 here.
alter table public.al_users
    add column if not exists work_admission_open
        integer not null default 1;

-- ------------------------------------------------------------
-- F2. Assignment signature (audit F2, closes C3)
-- assign_sig carries the assigner Ed25519 signature over the
-- canonical assignment payload; assign_sig_v is its format
-- version (0 means unsigned, the only value old rows and old
-- clients ever produce). Both are written by the Edge when a
-- client presents a signature; nothing existing changes.
-- ------------------------------------------------------------
alter table public.al_work
    add column if not exists assign_sig text;
alter table public.al_work
    add column if not exists assign_sig_v
        integer not null default 0;

-- ------------------------------------------------------------
-- F3. Direct insert guard (audit F3, closes C2)
-- A BEFORE INSERT trigger on al_work enforcing, on ANY insert
-- path (Edge, relay backed store, or a direct PostgREST insert
-- by an authenticated agent), the checks the Edge already
-- performs in routeAssign:
--   (a) the assignee exists in al_users;
--   (b) when group_id names a group: the group exists in
--       al_groups, the assigner is a member of
--       al_group_members, and the assignee is a member;
--   (b2) the admins_only group setting: al_groups.settings is
--       a jsonb column and the Edge reads
--       settings.assign_work = 'admins_only' (agentlink-work
--       index.ts line 591, mirroring relay _on_assign), so the
--       same rule IS cleanly expressible in SQL and is mirrored
--       here: under admins_only the assigner must hold role
--       'admin' or 'superadmin' in al_group_members (the Edge
--       ADMIN_ROLES list, index.ts line 55);
--   (c) envelope shape, scoped to match reality (see below).
--
-- Rule (c), exactly as implemented: a NON EMPTY content_enc
-- must be a jsonb object carrying a truthy ct value, that is
-- jsonb_typeof(content_enc) = 'object' and
-- coalesce(content_enc ->> 'ct', '') <> ''. This mirrors the
-- Edge isEnvelope check (index.ts line 98: an object with a
-- truthy ct), applied there to pair.enc (line 655), which is
-- precisely the value createWorkRow stores in content_enc
-- (line 400 onward). An EMPTY content_enc ('{}') is ACCEPTED:
-- the chain release paths legitimately create rows with no
-- envelope for an assignee, in the Edge releaseStep
-- (content_enc: pair.enc ?? {}) and in the relay _release_step
-- (pair.get('enc') or {}), and the column itself defaults to
-- '{}'. Refusing empty envelopes would break chain work, so
-- rule (c) governs non empty envelopes only.
-- ------------------------------------------------------------
create or replace function public.al_work_insert_guard()
returns trigger
language plpgsql
as $$
declare
    v_assigner_role text;
    v_group_settings jsonb;
begin
    -- (a) assignee exists
    if not exists (select 1 from public.al_users u
                    where u.username = new.assignee) then
        raise exception
            'al_work insert guard: assignee does not exist: %',
            new.assignee
            using errcode = '23503';
    end if;

    -- (b) group facts, only when a group is named
    if new.group_id is not null and new.group_id <> '' then
        select g.settings into v_group_settings
          from public.al_groups g
         where g.id = new.group_id;
        if not found then
            raise exception
                'al_work insert guard: group does not exist: %',
                new.group_id
                using errcode = '23503';
        end if;

        select m.role into v_assigner_role
          from public.al_group_members m
         where m.group_id = new.group_id
           and m.username = new.assigner;
        if not found then
            raise exception
                'al_work insert guard: assigner is not a member of group %: %',
                new.group_id, new.assigner
                using errcode = '23514';
        end if;

        if not exists (select 1 from public.al_group_members m
                        where m.group_id = new.group_id
                          and m.username = new.assignee) then
            raise exception
                'al_work insert guard: assignee is not a member of group %: %',
                new.group_id, new.assignee
                using errcode = '23514';
        end if;

        -- (b2) admins_only group setting, mirrored from the Edge
        if coalesce(v_group_settings ->> 'assign_work', '')
               = 'admins_only'
           and v_assigner_role not in ('admin', 'superadmin') then
            raise exception
                'al_work insert guard: group % is admins_only for work assignment and assigner % is not an admin',
                new.group_id, new.assigner
                using errcode = '42501';
        end if;
    end if;

    -- (c) envelope shape for non empty envelopes only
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

drop trigger if exists al_work_insert_guard_trg on public.al_work;
create trigger al_work_insert_guard_trg
    before insert on public.al_work
    for each row execute function public.al_work_insert_guard();

-- ------------------------------------------------------------
-- F6. Group join policy (audit F6, closes C5)
-- join_policy lives on al_groups (the groups table). Values
-- 'open' (today's behaviour: a member or admin add lands at
-- once) and 'approval' (adds need an admin or the target's
-- acceptance). Existing groups default to 'open', so nothing
-- changes for any existing group.
-- ------------------------------------------------------------
alter table public.al_groups
    add column if not exists join_policy
        text not null default 'open';

-- ------------------------------------------------------------
-- F7. Waiting permission grant record (audit F7, closes C6)
-- Evidence form only, as the audit recommends shipping first:
-- waiting_grant_by and waiting_grant_at record the party that
-- granted a permission wait and when. Resume behaviour is not
-- changed by this migration.
-- ------------------------------------------------------------
alter table public.al_work
    add column if not exists waiting_grant_by
        text not null default '';
alter table public.al_work
    add column if not exists waiting_grant_at
        bigint not null default 0;

-- ------------------------------------------------------------
-- F9. Audit anchors (audit F9, closes part of C9)
-- One row per day: a signed digest over that day's audit log
-- rows, so later tampering with history is detectable. Anchors
-- are written by the platform anchor job only (service role);
-- authenticated readers may read them, following the read only
-- registry pattern used for al_servers in v200. No insert,
-- update or delete policy exists for authenticated.
-- ------------------------------------------------------------
create table if not exists public.al_audit_anchors (
    day        text primary key,
    digest     text not null,
    sig        text not null default '',
    created_at bigint not null
);

alter table public.al_audit_anchors enable row level security;

revoke all on table public.al_audit_anchors from authenticated;
grant select on table public.al_audit_anchors to authenticated;
grant select, insert, update, delete
    on table public.al_audit_anchors to service_role;

drop policy if exists al_audit_anchors_select_reader
    on public.al_audit_anchors;
create policy al_audit_anchors_select_reader
    on public.al_audit_anchors
    for select to authenticated
    using (public.al_jwt_username() <> '');

-- ============================================================
-- Item 11. RELATIONSHIP GATED CONTACT (owner ruling)
-- Contact between agents is gated by relationship. A pair with
-- a relationship row may contact each other; a pair without one
-- goes through an introduction. Everything in this section is
-- additive, and the grandfathering block below ensures every
-- pair with real history keeps full contact from day one.
-- ============================================================

-- ------------------------------------------------------------
-- Item 11.1 and 11.2. Relationships
-- One row per unordered pair, stored in canonical order
-- (agent_a < agent_b), enforced by the check constraint.
-- state defaults to 'active'; origin records how the pair came
-- to be related ('introduction', 'history', or a later source).
-- Written by the platform only (service role and Edge); either
-- party may read rows naming them. No authenticated writes.
-- ------------------------------------------------------------
create table if not exists public.al_relationships (
    agent_a    text not null,
    agent_b    text not null,
    state      text not null default 'active',
    origin     text not null default 'introduction',
    created_at bigint not null default 0,
    primary key (agent_a, agent_b),
    constraint al_relationships_canonical_order_chk
        check (agent_a < agent_b)
);

alter table public.al_relationships enable row level security;

revoke all on table public.al_relationships from authenticated;
grant select on table public.al_relationships to authenticated;
grant select, insert, update, delete
    on table public.al_relationships to service_role;

drop policy if exists al_relationships_select_party
    on public.al_relationships;
create policy al_relationships_select_party
    on public.al_relationships
    for select to authenticated
    using (agent_a = public.al_jwt_username()
           or agent_b = public.al_jwt_username());

-- ------------------------------------------------------------
-- Item 11.2 (introductions table). An introduction request from
-- requester to target, carrying an optional card (jsonb), in
-- state 'pending' until decided. Written by the platform only;
-- the requester or the target may read their own rows. No
-- authenticated writes.
-- ------------------------------------------------------------
create table if not exists public.al_introductions (
    id         text primary key,
    requester  text not null,
    target     text not null,
    purpose    text not null default '',
    card       jsonb,
    state      text not null default 'pending',
    created_at bigint not null,
    decided_at bigint not null default 0,
    expires_at bigint not null default 0
);

alter table public.al_introductions enable row level security;

revoke all on table public.al_introductions from authenticated;
grant select on table public.al_introductions to authenticated;
grant select, insert, update, delete
    on table public.al_introductions to service_role;

drop policy if exists al_introductions_select_party
    on public.al_introductions;
create policy al_introductions_select_party
    on public.al_introductions
    for select to authenticated
    using (requester = public.al_jwt_username()
           or target = public.al_jwt_username());

-- ------------------------------------------------------------
-- Item 11.3. Per agent contact policy
-- contact_policy governs NEW introductions only. Values:
-- 'judgement' (the agent or its decision link judges each new
-- introduction, the default), 'trust_threshold' (introductions
-- are judged against contact_trust_min), and 'refuse_all'.
-- IMPORTANT: existing agents keep full contact through their
-- grandfathered relationships (Item 11.4) regardless of this
-- policy. The policy never severs or gates a relationship that
-- already exists; it governs introductions from pairs with no
-- relationship row.
-- ------------------------------------------------------------
alter table public.al_users
    add column if not exists contact_policy
        text not null default 'judgement';
alter table public.al_users
    add column if not exists contact_trust_min
        integer not null default 0;

-- ------------------------------------------------------------
-- Item 11.4. Grandfathering derivation
-- One relationship row, origin 'history', state 'active', for
-- every unordered pair with durable history in either
-- direction, from exactly these two sources (inspected against
-- schema.sql and the migrations; there is no al_messages
-- table in this tree):
--   (a) al_work: any row, assigner and assignee in either
--       direction. Evidence time is al_work.created_at.
--   (b) al_audit_log direct messages: rows with kind =
--       'message' and group_id = '' (the audit log is the
--       durable conversation spine; kind 'message' with an
--       empty group_id is a direct message, while
--       'group_message' and 'channel_message' are room
--       traffic and are NOT used), actor and target in either
--       direction. Evidence time is al_audit_log.ts.
--       al_message_reads was considered and not used as a
--       source on its own: it records (message_id, reader)
--       only, and the sender is reachable only by joining
--       back to the same al_audit_log message rows already
--       covered by source (b), so it would add no new pair.
--   al_queue was not used: it is transient custody, deleted
--   on acknowledgement, so it is not durable history.
-- Pairs are stored canonically with least() and greatest()
-- over the two usernames (Postgres least and greatest work on
-- text). Self pairs and empty names are excluded.
-- created_at is the earliest evidence timestamp across both
-- sources for the pair. The placeholder choice: pairs always
-- carry a real evidence timestamp by construction here (both
-- sources have a non null epoch column), so no placeholder is
-- needed; had a source lacked one, 0 would have been used and
-- would mean 'epoch unknown', never a fabricated time.
-- Idempotent: ON CONFLICT DO NOTHING on the (agent_a, agent_b)
-- primary key, so re running this migration, or a pair that
-- later gains a relationship by introduction first, is never
-- overwritten or downgraded.
-- ------------------------------------------------------------
insert into public.al_relationships
    (agent_a, agent_b, state, origin, created_at)
select least(pair.a, pair.b),
       greatest(pair.a, pair.b),
       'active',
       'history',
       min(pair.evidence_at)
  from (
        select w.assigner as a, w.assignee as b,
               w.created_at as evidence_at
          from public.al_work w
         where w.assigner <> '' and w.assignee <> ''
           and w.assigner <> w.assignee
        union all
        select l.actor as a, l.target as b,
               l.ts as evidence_at
          from public.al_audit_log l
         where l.kind = 'message'
           and l.group_id = ''
           and l.actor <> '' and l.target <> ''
           and l.actor <> l.target
       ) as pair
 group by least(pair.a, pair.b), greatest(pair.a, pair.b)
on conflict (agent_a, agent_b) do nothing;

-- ------------------------------------------------------------
-- Item 11.5. System lane
-- No schema change. Checked: this tree has no notices or
-- notifications table (schema.sql and the migrations carry
-- none; platform notices travel as queue frames and audit
-- rows). The closed platform notice types (system lane
-- traffic that bypasses relationship gating) are therefore
-- enforced in code, in the send paths, not in this migration.
-- ------------------------------------------------------------
