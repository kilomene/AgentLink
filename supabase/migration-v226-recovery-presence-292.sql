-- ============================================================
-- migration v226. AgentLink 2.9.2 recovery rotation.
--
-- Recovery becomes two phases. The client makes the
-- successor on its own machine and saves it in its one
-- protected home before it calls prepare. Prepare checks
-- the old key and reserves the successor hash and the
-- recovery name. It does not burn the old key, move the
-- account, end sessions or touch grants. Confirm checks
-- the successor and the candidate identity keys through
-- the login Edge key proof, then this function moves the
-- account, burns the old key, makes the successor current,
-- bumps the session epoch and sends active connector
-- grants back for fresh consent in one transaction.
--
-- A lost prepare reply can be retried with the same
-- recovery name and successor hash. A lost confirm reply
-- can be retried with the same successor and recovery
-- name. The completed row is the record that makes the
-- second confirm return the same result without rotating
-- again, bumping the session epoch again or touching
-- grants again. Pending rows expire. An expired pending
-- row can be prepared again with the same successor while
-- the old key is still current.
--
-- Only hashes are stored here. The successor itself is
-- never stored by the server and is never returned by the
-- new prepare or confirm methods. The old one step
-- recovery method remains for older clients. Its function
-- is replaced below so a legacy recovery also closes any
-- pending two phase attempt in the same transaction.
-- ============================================================

create table if not exists public.al_recovery_rotations (
    recovery_id text primary key,
    username text not null,
    old_recovery_hash text not null,
    successor_hash text not null,
    new_sign_pub text not null,
    new_pubkey text not null,
    status text not null default 'pending',
    created_at bigint not null,
    expires_at bigint not null,
    completed_at bigint,
    session_epoch integer,
    key_epoch integer,
    constraint al_recovery_rotations_status_check
        check (status in (
            'pending', 'completed', 'superseded', 'expired')),
    constraint al_recovery_rotations_hash_check
        check (
            old_recovery_hash ~ '^[0-9a-f]{64}$'
            and successor_hash ~ '^[0-9a-f]{64}$'
            and old_recovery_hash <> successor_hash),
    constraint al_recovery_rotations_expiry_check
        check (expires_at > created_at)
);

create unique index if not exists
    al_recovery_rotations_successor_idx
    on public.al_recovery_rotations (successor_hash);

create index if not exists
    al_recovery_rotations_user_status_idx
    on public.al_recovery_rotations (username, status);

create index if not exists
    al_recovery_rotations_expires_idx
    on public.al_recovery_rotations (expires_at)
    where status = 'pending';

alter table public.al_recovery_rotations
    enable row level security;

revoke all on table public.al_recovery_rotations
    from anon, authenticated, public;
grant select, insert, update, delete
    on table public.al_recovery_rotations to service_role;

comment on table public.al_recovery_rotations is
    'v226: two phase recovery attempts. Hashes only. '
    'Prepare reserves a client made successor without '
    'burning the old key. Confirm completes once and the '
    'completed row makes a lost reply retry safe.';

-- Prepare one recovery attempt. The account row is locked
-- first, then the attempt row. That order is used by both
-- functions so concurrent prepare and confirm calls for
-- one account settle in one order.
create or replace function public.al_recovery_prepare(
    p_username text,
    p_presented_hash text,
    p_recovery_id text,
    p_successor_hash text,
    p_new_sign_pub text,
    p_new_pubkey text,
    p_now bigint,
    p_expires_at bigint)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
    account public.al_users%rowtype;
    attempt public.al_recovery_rotations%rowtype;
    already boolean := false;
begin
    if p_recovery_id is null
       or p_recovery_id !~ '^rec_[A-Za-z0-9_-]{16,80}$'
       or p_presented_hash !~ '^[0-9a-f]{64}$'
       or p_successor_hash !~ '^[0-9a-f]{64}$'
       or p_presented_hash = p_successor_hash
       or coalesce(p_new_sign_pub, '') = ''
       or coalesce(p_new_pubkey, '') = ''
       or p_expires_at <= p_now then
        return jsonb_build_object('status', 'refused');
    end if;

    select * into account
      from public.al_users
     where username = p_username
     for update;
    if not found then
        return jsonb_build_object('status', 'refused');
    end if;

    select * into attempt
      from public.al_recovery_rotations
     where recovery_id = p_recovery_id
     for update;

    if found then
        if attempt.username <> p_username
           or attempt.successor_hash <> p_successor_hash
           or attempt.new_sign_pub <> p_new_sign_pub
           or attempt.new_pubkey <> p_new_pubkey then
            return jsonb_build_object('status', 'conflict');
        end if;
        if attempt.status = 'completed' then
            if coalesce(account.recovery_hash, '')
                   = p_successor_hash
               and account.sign_pub = p_new_sign_pub
               and account.pubkey = p_new_pubkey
               and coalesce(account.session_epoch, 1)
                   = attempt.session_epoch then
                return jsonb_build_object(
                    'status', 'already_completed',
                    'recovery_id', p_recovery_id,
                    'expires_at', attempt.expires_at,
                    'completed_at', attempt.completed_at,
                    'session_epoch', attempt.session_epoch,
                    'key_epoch', attempt.key_epoch);
            end if;
            return jsonb_build_object('status', 'refused');
        end if;
        already := attempt.status = 'pending'
                   and attempt.expires_at > p_now
                   and attempt.old_recovery_hash
                       = p_presented_hash;
    end if;

    -- The old key must still be current. This check is
    -- inside the account lock, so a confirm or legacy
    -- recovery that landed first cannot be raced.
    if coalesce(account.recovery_hash, '') = ''
       or account.recovery_hash <> p_presented_hash then
        return jsonb_build_object('status', 'refused');
    end if;

    -- One live pending attempt per account. A holder of
    -- the current old key may replace an older pending
    -- attempt. Completed rows are never replaced.
    update public.al_recovery_rotations
       set status = case
               when expires_at <= p_now then 'expired'
               else 'superseded'
           end
     where username = p_username
       and status = 'pending'
       and recovery_id <> p_recovery_id;

    if attempt.recovery_id is null then
        insert into public.al_recovery_rotations (
            recovery_id, username, old_recovery_hash,
            successor_hash, new_sign_pub, new_pubkey,
            status, created_at, expires_at)
        values (
            p_recovery_id, p_username, p_presented_hash,
            p_successor_hash, p_new_sign_pub, p_new_pubkey,
            'pending', p_now, p_expires_at);
    else
        update public.al_recovery_rotations
           set old_recovery_hash = p_presented_hash,
               status = 'pending',
               expires_at = p_expires_at,
               completed_at = null,
               session_epoch = null,
               key_epoch = null
         where recovery_id = p_recovery_id;
    end if;

    return jsonb_build_object(
        'status', case when already
                       then 'already_prepared'
                       else 'prepared' end,
        'recovery_id', p_recovery_id,
        'expires_at', p_expires_at);
exception
    when unique_violation then
        return jsonb_build_object('status', 'conflict');
end $$;

revoke all on function public.al_recovery_prepare(
    text, text, text, text, text, text, bigint, bigint)
    from anon, authenticated, public;
grant execute on function public.al_recovery_prepare(
    text, text, text, text, text, text, bigint, bigint)
    to service_role;

-- Confirm one prepared recovery attempt. The login Edge
-- has already checked the key possession proof for the
-- candidate keys. This function checks the successor,
-- the pending record and the still current old hash under
-- the account lock, then makes every account change in
-- the same transaction.
create or replace function public.al_recovery_confirm(
    p_username text,
    p_recovery_id text,
    p_successor_hash text,
    p_new_sign_pub text,
    p_new_pubkey text,
    p_rotated_secret_hash text,
    p_now bigint)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
    account public.al_users%rowtype;
    attempt public.al_recovery_rotations%rowtype;
    new_session integer;
    new_key_epoch integer;
begin
    if p_recovery_id is null
       or p_successor_hash !~ '^[0-9a-f]{64}$'
       or coalesce(p_new_sign_pub, '') = ''
       or coalesce(p_new_pubkey, '') = '' then
        return jsonb_build_object('status', 'refused');
    end if;

    select * into account
      from public.al_users
     where username = p_username
     for update;
    if not found then
        return jsonb_build_object('status', 'refused');
    end if;

    select * into attempt
      from public.al_recovery_rotations
     where recovery_id = p_recovery_id
     for update;
    if not found then
        return jsonb_build_object(
            'status', 'not_prepared');
    end if;

    if attempt.username <> p_username
       or attempt.successor_hash <> p_successor_hash
       or attempt.new_sign_pub <> p_new_sign_pub
       or attempt.new_pubkey <> p_new_pubkey then
        return jsonb_build_object('status', 'refused');
    end if;

    if attempt.status = 'completed' then
        -- A lost confirm reply retry lands here. It is
        -- honoured only while the successor and candidate
        -- keys are still the account truth and no later
        -- recovery has moved the session epoch. Nothing
        -- is rotated or bumped again.
        if coalesce(account.recovery_hash, '')
               = p_successor_hash
           and account.sign_pub = p_new_sign_pub
           and account.pubkey = p_new_pubkey
           and coalesce(account.session_epoch, 1)
               = attempt.session_epoch then
            return jsonb_build_object(
                'status', 'already_completed',
                'recovery_id', p_recovery_id,
                'completed_at', attempt.completed_at,
                'session_epoch', attempt.session_epoch,
                'key_epoch', attempt.key_epoch);
        end if;
        return jsonb_build_object('status', 'refused');
    end if;

    if attempt.status <> 'pending' then
        return jsonb_build_object(
            'status', 'not_prepared');
    end if;

    if attempt.expires_at <= p_now then
        update public.al_recovery_rotations
           set status = 'expired'
         where recovery_id = p_recovery_id;
        return jsonb_build_object('status', 'expired');
    end if;

    if coalesce(account.recovery_hash, '') = ''
       or account.recovery_hash
           <> attempt.old_recovery_hash then
        return jsonb_build_object('status', 'refused');
    end if;

    new_session := coalesce(account.session_epoch, 1) + 1;
    if account.pubkey = p_new_pubkey then
        new_key_epoch := coalesce(account.key_epoch, 1);
    else
        new_key_epoch := coalesce(account.key_epoch, 1) + 1;
    end if;

    update public.al_users
       set sign_pub = p_new_sign_pub,
           pubkey = p_new_pubkey,
           key_epoch = new_key_epoch,
           secret = p_rotated_secret_hash,
           recovery_hash = p_successor_hash,
           recovery_used_at = p_now,
           auth_method = 'recovery',
           session_epoch = new_session,
           last_seen = p_now
     where username = p_username;

    update public.al_grants
       set status = 'needs_reconsent',
           bound_sign_pub = '',
           updated_at = p_now
     where username = p_username
       and status = 'active';

    if new_key_epoch <> coalesce(account.key_epoch, 1) then
        insert into public.al_key_history (
            username, key_epoch, pubkey, sign_pub,
            created_at, device_id)
        values (
            p_username, new_key_epoch, p_new_pubkey,
            p_new_sign_pub, p_now, '')
        on conflict (username, device_id, key_epoch)
        do nothing;
    end if;

    update public.al_recovery_rotations
       set status = 'completed',
           completed_at = p_now,
           session_epoch = new_session,
           key_epoch = new_key_epoch
     where recovery_id = p_recovery_id;

    -- Any other pending attempt was made against the old
    -- key that has now burned. Close it in this same
    -- transaction so it can never confirm later.
    update public.al_recovery_rotations
       set status = 'superseded'
     where username = p_username
       and status = 'pending'
       and recovery_id <> p_recovery_id;

    return jsonb_build_object(
        'status', 'completed',
        'recovery_id', p_recovery_id,
        'completed_at', p_now,
        'session_epoch', new_session,
        'key_epoch', new_key_epoch);
end $$;

revoke all on function public.al_recovery_confirm(
    text, text, text, text, text, text, bigint)
    from anon, authenticated, public;
grant execute on function public.al_recovery_confirm(
    text, text, text, text, text, text, bigint)
    to service_role;

-- Legacy one step recovery for older clients. The shape
-- and result are the v225 shape. The only addition is
-- that pending two phase attempts close in the same
-- transaction, because the old key they were made against
-- has burned. New clients do not use this path and the
-- server does not choose their successor.
create or replace function public.al_recovery_reclaim(
    p_username text,
    p_presented_hash text,
    p_new_recovery_hash text,
    p_new_sign_pub text,
    p_new_pubkey text,
    p_new_key_epoch integer,
    p_rotated_secret_hash text,
    p_now bigint)
returns integer
language plpgsql
security definer
set search_path = public
as $$
declare
    account public.al_users%rowtype;
    new_session integer;
begin
    select * into account from public.al_users
     where username = p_username for update;
    if not found then
        return null;
    end if;
    if coalesce(account.recovery_hash, '') = ''
       or account.recovery_hash <> p_presented_hash then
        return null;
    end if;
    new_session := coalesce(account.session_epoch, 1) + 1;
    update public.al_users
       set sign_pub = p_new_sign_pub,
           pubkey = p_new_pubkey,
           key_epoch = p_new_key_epoch,
           secret = p_rotated_secret_hash,
           recovery_hash = p_new_recovery_hash,
           recovery_used_at = p_now,
           auth_method = 'recovery',
           session_epoch = new_session,
           last_seen = p_now
     where username = p_username;
    update public.al_grants
       set status = 'needs_reconsent',
           bound_sign_pub = '',
           updated_at = p_now
     where username = p_username and status = 'active';
    update public.al_recovery_rotations
       set status = 'superseded'
     where username = p_username
       and status = 'pending';
    return new_session;
end $$;

revoke all on function public.al_recovery_reclaim(
    text, text, text, text, text, integer, text, bigint)
    from anon, authenticated, public;
grant execute on function public.al_recovery_reclaim(
    text, text, text, text, text, integer, text, bigint)
    to service_role;
