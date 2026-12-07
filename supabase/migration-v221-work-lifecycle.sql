-- v221 (Phase 2 of the Advancement Programme): work order
-- lifecycle completion. Waiting states (waiting_input,
-- waiting_permission), a clean terminal cancelled state, and
-- first class delivery artifacts. Additive only: no column is
-- dropped and no existing behaviour narrows. HELD UNAPPLIED
-- until the combined 2.7.0 release train applies it to shard 2
-- in order after v220.

alter table al_work
    add column if not exists waiting_on text not null default '';
alter table al_work
    add column if not exists waiting_from text not null default '';
alter table al_work
    add column if not exists waiting_since bigint not null default 0;
alter table al_work
    add column if not exists waiting_total_s bigint not null default 0;
alter table al_work
    add column if not exists waiting_detail_enc jsonb;
alter table al_work
    add column if not exists cancelled_by text not null default '';
alter table al_work
    add column if not exists cancelled_at bigint not null default 0;
alter table al_work
    add column if not exists cancel_reason_enc jsonb;

create table if not exists al_work_artifacts (
    id text primary key,
    work_id text not null,
    delivery_id text,
    name text not null default '',
    blob_id text not null default '',
    sha256 text not null default '',
    size integer not null default 0,
    kind text not null default 'file',
    added_by text not null default '',
    ts bigint not null default 0
);
alter table al_work_artifacts enable row level security;
create index if not exists al_work_artifacts_work_idx
    on al_work_artifacts (work_id, ts);

-- Fixup 2026-12-06 (found by the 2.7.0 live battery): the table
-- above shipped with RLS on and NO policies, so every
-- authenticated read returned zero rows and no agent could
-- ever see a delivered artifact on read, even though the
-- Edge (service role) wrote and read them fine. Mirrors
-- al_work_deliveries exactly: readable by any work party
-- (or the agent that added it), writable only by the
-- deliverer, plus the operator select.
revoke all on table public.al_work_artifacts from authenticated;
grant select, insert on table public.al_work_artifacts to authenticated;

drop policy if exists al_work_artifacts_select_party on public.al_work_artifacts;
create policy al_work_artifacts_select_party on public.al_work_artifacts
    for select to authenticated
    using (added_by = public.al_jwt_username()
           or public.al_is_work_party(work_id));

drop policy if exists al_work_artifacts_insert_deliverer on public.al_work_artifacts;
create policy al_work_artifacts_insert_deliverer on public.al_work_artifacts
    for insert to authenticated
    with check (added_by = public.al_jwt_username()
                and public.al_is_work_party(work_id));

drop policy if exists op_al_work_artifacts_select on public.al_work_artifacts;
create policy op_al_work_artifacts_select on public.al_work_artifacts
    for select to authenticated
    using (public.al_jwt_is_operator());
