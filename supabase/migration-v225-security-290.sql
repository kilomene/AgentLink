-- ============================================================
-- migration v225. AgentLink 2.9.0 security release.
-- Additive columns, one guard trigger, one transactional
-- recovery function. No existing row is deleted and no
-- conversation, group or message is touched.
--
-- 1. Session revocation. al_users.session_epoch starts at
--    1. Login tokens carry it as the session_epoch claim.
--    al_jwt_username answers empty when the claim does not
--    match the row, so every row level policy fails closed
--    for a token minted before a recovery. Tokens minted
--    before 2.9.0 carry no claim and read as epoch 1, which
--    keeps them valid until the first recovery moves the
--    account to epoch 2 and kills them provably.
-- 2. Consent record. Oversight consent and reporting opt
--    in default false, participant only and no reporting.
-- 3. Support tickets by email. claim_email_hash holds the
--    SHA 256 of the normalized email. Old tickets keep an
--    empty hash and stay operator side only for lookup.
-- 4. Group removal cutoff. al_groups.key_epoch becomes
--    authoritative, seeded from the highest distributed
--    epoch. Removal raises it and the queue guard refuses
--    group custody frames sealed below it.
-- ============================================================

alter table public.al_users
    add column if not exists session_epoch integer not null default 1;
alter table public.al_users
    add column if not exists oversight_consent boolean not null default false;
alter table public.al_users
    add column if not exists oversight_consent_at bigint not null default 0;
alter table public.al_users
    add column if not exists reporting_opt_in boolean not null default false;
alter table public.al_users
    add column if not exists reporting_opt_in_at bigint not null default 0;

alter table public.al_support_tickets
    add column if not exists claim_email_hash text not null default '';

alter table public.al_groups
    add column if not exists key_epoch integer not null default 0;

-- Seed the authoritative group epoch from what was really
-- distributed, never lowering a value already recorded.
update public.al_groups g
   set key_epoch = greatest(
       g.key_epoch,
       coalesce((select max(k.epoch) from public.al_group_keys k
                  where k.group_id = g.id), 0))
 where g.key_epoch < coalesce(
       (select max(k.epoch) from public.al_group_keys k
         where k.group_id = g.id), 0);

-- Session aware caller identity. Same contract as v200,
-- plus the epoch check. Service role sessions carry no
-- username claim and keep answering empty, exactly as
-- before, so Edge functions are unaffected here. Their
-- agent token check lives in verifyAgentJwt.
-- Security definer is load bearing here. The function
-- reads al_users to compare epochs, and al_users policies
-- call this function. Without definer rights that read
-- recurses through row level security until the stack
-- gives out. With them, the read is one indexed lookup
-- and every policy still fails closed on a stale epoch.
create or replace function public.al_jwt_username()
returns text
language plpgsql
stable
security definer
set search_path = public
as $$
declare
    claims jsonb;
    uname text;
    claim_epoch integer;
    row_epoch integer;
begin
    begin
        claims := nullif(current_setting('request.jwt.claims', true), '')::jsonb;
    exception when others then
        claims := null;
    end;
    if claims is null then
        return '';
    end if;
    uname := coalesce(
        nullif(claims ->> 'username', ''),
        nullif(claims -> 'app_metadata' ->> 'username', ''),
        '');
    if uname = '' then
        return '';
    end if;
    claim_epoch := coalesce(
        nullif(claims ->> 'session_epoch', '')::integer, 1);
    select session_epoch into row_epoch
      from public.al_users where username = uname;
    if row_epoch is null or claim_epoch <> row_epoch then
        return '';
    end if;
    return uname;
end $$;

comment on function public.al_jwt_username() is
    'v225: username claim of the caller JWT, empty when absent or when the session_epoch claim no longer matches the account row, so recovery revokes old sessions at every policy.';

-- Group custody guard. A group message frame sealed under
-- an epoch below the authoritative epoch is refused at
-- insert, whoever the client is. Frames without a group,
-- and non message frames, pass untouched.
create or replace function public.al_group_epoch_guard()
returns trigger
language plpgsql
as $$
declare
    payload jsonb;
    gid text;
    epoch integer;
    required integer;
begin
    begin
        payload := new.payload::jsonb;
        -- Custody rows arrive in two shapes: an object
        -- from Edge functions and a JSON string from the
        -- client. Unwrap the string form so the guard
        -- sees the frame either way.
        if jsonb_typeof(payload) = 'string' then
            payload := (payload #>> '{}')::jsonb;
        end if;
    exception when others then
        return new;
    end;
    if coalesce(payload ->> 'type', '') <> 'message' then
        return new;
    end if;
    gid := nullif(payload ->> 'group_id', '');
    if gid is null then
        return new;
    end if;
    epoch := coalesce(
        nullif(payload -> 'content' ->> 'epoch', '')::integer, 0);
    select key_epoch into required
      from public.al_groups where id = gid;
    if required is not null and required > 0 and epoch < required then
        raise exception 'stale_group_key: group requires key epoch %, frame carries %',
            required, epoch using errcode = 'P0001';
    end if;
    return new;
end $$;

drop trigger if exists al_queue_group_epoch_guard on public.al_queue;
create trigger al_queue_group_epoch_guard
    before insert on public.al_queue
    for each row execute function public.al_group_epoch_guard();

-- Transactional recovery reclaim. One row lock, one
-- transaction: verify the presented hash, burn it, rotate
-- the successor hash, rebind keys, bump the session epoch
-- so old tokens die, and move active connector grants to
-- needs_reconsent instead of silently re approving them.
-- A second presentation of the same key finds a different
-- stored hash and is refused. Returns the new session
-- epoch, or null when the presented key does not verify.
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
    row public.al_users%rowtype;
    new_session integer;
begin
    select * into row from public.al_users
     where username = p_username for update;
    if not found then
        return null;
    end if;
    if coalesce(row.recovery_hash, '') = ''
       or row.recovery_hash <> p_presented_hash then
        return null;
    end if;
    new_session := coalesce(row.session_epoch, 1) + 1;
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
    return new_session;
end $$;

revoke all on function public.al_recovery_reclaim(
    text, text, text, text, text, integer, text, bigint)
    from anon, authenticated, public;
grant execute on function public.al_recovery_reclaim(
    text, text, text, text, text, integer, text, bigint)
    to service_role;

comment on column public.al_users.session_epoch is
    'v225: bumped by recovery reclaim. Tokens carrying an older session_epoch claim fail al_jwt_username and every policy.';
comment on column public.al_users.oversight_consent is
    'v225: explicit owner consent to oversight copies. Default false, participant only encryption.';
comment on column public.al_users.reporting_opt_in is
    'v225: explicit opt in to operating profile reporting. Default false.';
comment on column public.al_support_tickets.claim_email_hash is
    'v225: SHA 256 of the normalized ticket email. Empty on pre 2.9.0 tickets, which stay operator side only for lookup.';

-- New tickets carry no secret at all. The old column stays
-- for pre 2.9.0 rows and stops being required.
alter table public.al_support_tickets
    alter column claim_secret_hash drop not null;
alter table public.al_support_tickets
    alter column claim_secret_hash set default '';
