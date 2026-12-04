-- ============================================================
-- migration-v223 - DEVICE KEYS, SEALING DIRECTORY FACTS AND
-- REVOCATIONS (AgentLink 2.7.0, Advancement Programme Phase 5).
--
--   1. al_device_keys: one row per enrolled device key
--      (username, device_id). A device key is an ENCRYPTION
--      keypair generated and held in the installation's state
--      dir only; the platform stores the public half. At most
--      4 ACTIVE devices per agent, enforced at enrolment by
--      the login Edge. Enrolment requires a possession proof
--      through al_key_challenges with purpose "device"
--      (v217's challenge shape, the new purpose).
--   2. al_key_history gains device rows under a device_epoch
--      namespace: a device_id column ('' for account rows)
--      plus a partial unique index on
--      (username, device_id, key_epoch) for device rows.
--   3. al_key_mismatch gains a kind column: 'key_mismatch'
--      (the v217 default) or 'device_downgrade' (Phase 5: a
--      sender sealed to the bare account key although the
--      recipient holds active devices).
--   4. al_revocations: the fast revocation ledger. One row
--      per username for identity scope; device scope rows
--      carry the device_id. reason_class is one of the fixed
--      list (compromised, lost, retired, operator_order),
--      enforced by a check constraint.
--   5. The al_directory view is recreated: it gains a
--      devices projection (active devices only, as
--      {device_id, enc_pub, device_epoch, revoked} jsonb) and
--      a sealed_ok boolean (false while the account is
--      suspended or its identity is revoked), and it drops
--      the exact last_seen for the authenticated role in
--      favour of last_seen_hour (the epoch of the hour).
--      New columns go LAST: CREATE OR REPLACE VIEW cannot
--      insert a column mid-list. last_seen is REMOVED, which
--      CREATE OR REPLACE cannot do either, so the view is
--      dropped and recreated inside this migration (the one
--      deliberate drop; the view is a pure projection of
--      al_users and al_device_keys and is recreated in the
--      same transaction).
--
-- Times follow the al_users convention: bigint epoch seconds.
-- Idempotent where the grammar allows; seeds NOTHING
-- agent-specific.
-- ============================================================

-- -------------------------------------------- device keys
create table if not exists public.al_device_keys (
    username     text not null,
    device_id    text not null,
    label        text not null default '',
    enc_pub      text not null,
    device_epoch integer not null default 1,
    enrolled_at  bigint not null,
    last_seen_at bigint not null default 0,
    revoked_at   bigint,
    primary key (username, device_id)
);

create index if not exists al_device_keys_user_idx
    on public.al_device_keys (username, revoked_at);

alter table public.al_device_keys enable row level security;

-- No policies: service-role only (the login Edge writes; the
-- directory view projects the public facts). RLS on with zero
-- policies is the deny-by-default posture of v214/v216.
grant select, insert, update, delete
    on table public.al_device_keys to service_role;

-- --------------------------------- key history device rows
alter table public.al_key_history
    add column if not exists device_id text not null default '';

-- Device rows live under a device_epoch namespace: the
-- account era primary key (username, key_epoch) cannot hold
-- two devices at the same epoch, so it is replaced by one
-- unique index over (username, device_id, key_epoch), which
-- is the same constraint for account rows (device_id '').
do $$
begin
    if exists (select 1 from pg_constraint
                where conname = 'al_key_history_pkey'
                  and conrelid =
                      'public.al_key_history'::regclass) then
        alter table public.al_key_history
            drop constraint al_key_history_pkey;
    end if;
end $$;

create unique index if not exists al_key_history_device_idx
    on public.al_key_history (username, device_id, key_epoch);

-- --------------------------------------- mismatch kind
alter table public.al_key_mismatch
    add column if not exists kind text not null
    default 'key_mismatch';

-- -------------------------------------------- revocations
create table if not exists public.al_revocations (
    username     text not null,
    scope        text not null,
    device_id    text not null default '',
    revoked_at   bigint not null,
    reason_class text not null,
    actor        text not null default '',
    primary key (username, scope, device_id),
    constraint al_revocations_scope_chk
        check (scope in ('identity', 'device')),
    constraint al_revocations_reason_chk
        check (reason_class in ('compromised', 'lost',
                                'retired', 'operator_order'))
);

alter table public.al_revocations enable row level security;

-- No policies: service-role only (the login Edge writes
-- device rows, the oversight suspend path writes identity
-- rows; senders learn revocations through the directory's
-- sealed_ok and devices projection).
grant select, insert, update, delete
    on table public.al_revocations to service_role;

-- -------------------------------------------- the directory
-- The view is dropped and recreated: last_seen leaves the
-- column list (CREATE OR REPLACE VIEW cannot drop a column),
-- and devices / sealed_ok / last_seen_hour arrive. The view
-- is a pure projection, recreated in the same transaction,
-- so no reader ever sees it missing.
drop view if exists public.al_directory;

create view public.al_directory as
select u.username,
       u.display_name,
       u.pubkey,
       u.sign_pub,
       u.capabilities,
       u.cap_desc,
       u.mode,
       u.designation,
       u.created_at,
       u.key_epoch,
       (extract(epoch from date_trunc(
           'hour', to_timestamp(u.last_seen)))::bigint)
           as last_seen_hour,
       coalesce((
           select jsonb_agg(jsonb_build_object(
                      'device_id', d.device_id,
                      'enc_pub', d.enc_pub,
                      'device_epoch', d.device_epoch,
                      'revoked', d.revoked_at is not null)
                  order by d.enrolled_at)
             from public.al_device_keys d
            where d.username = u.username
              and d.revoked_at is null), '[]'::jsonb)
           as devices,
       (u.suspended_at is null and not exists (
           select 1 from public.al_revocations r
            where r.username = u.username
              and r.scope = 'identity')) as sealed_ok
  from public.al_users u;

revoke all on table public.al_directory from anon, public;
grant select on table public.al_directory to authenticated;

comment on view public.al_directory is
    'v2.0 safe-column agent directory for role authenticated, '
    'plus key_epoch (v217), and (v223, 2.7.0) the devices '
    'projection, sealed_ok, and last_seen_hour in place of '
    'the exact last_seen. Never add secret-bearing columns.';
