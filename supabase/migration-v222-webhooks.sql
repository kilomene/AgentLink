-- v222 (Phase 3 of the Advancement Programme): signed webhooks
-- with a long poll fallback, and message priority classes.
-- Additive only. HELD UNAPPLIED until the combined 2.7.0
-- release train applies it to shard 2 in order after v221.
--
-- The webhook fanout rides the doorbell family: an AFTER INSERT
-- trigger on al_doorbell_outbox adds a sibling delivery row for
-- every tap whose owner holds an enabled webhook subscribed to
-- the mapped event. card_revoked is the one exception (a
-- suspended agent gets no doorbell tap): the revocation writers
-- (oversight suspend, the cards revoke route) insert its
-- delivery row directly.
--
-- The deliver tick: pg_cron calls al_webhook_tick() every
-- minute; the tick reads the Edge base and the internal secret
-- from the single al_webhook_config row (written by the deploy
-- step, never by this file, so no secret ever lives in a
-- migration) and posts to the webhooks Edge deliver route via
-- pg_net when that extension is present. Without pg_net or
-- without the config row the tick is a no-op and deliveries
-- wait, undelivered but durable.

create table if not exists al_webhooks (
    username text primary key,
    url text not null,
    secret_enc text not null,
    events text[] not null default '{}',
    enabled boolean not null default true,
    created_at bigint not null default 0,
    updated_at bigint not null default 0
);
alter table al_webhooks enable row level security;

create table if not exists al_webhook_deliveries (
    id text primary key,
    username text not null,
    event_ref text not null default '',
    kind text not null default '',
    attempt integer not null default 0,
    last_code integer not null default 0,
    status text not null default 'pending',
    next_at bigint not null default 0,
    created_at bigint not null default 0,
    delivered_at bigint not null default 0
);
alter table al_webhook_deliveries enable row level security;
create index if not exists al_webhook_deliveries_due_idx
    on al_webhook_deliveries (status, next_at);
create index if not exists al_webhook_deliveries_user_idx
    on al_webhook_deliveries (username, created_at desc);

create table if not exists al_webhook_config (
    id integer primary key,
    functions_base text not null default '',
    internal_secret text not null default ''
);
alter table al_webhook_config enable row level security;

create or replace function public.al_webhook_fanout()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
declare
    now_s bigint := extract(epoch from now())::bigint;
    hook record;
    mapped text := '';
    is_mention boolean := false;
begin
    select * into hook from public.al_webhooks
     where username = new.username and enabled;
    if not found then
        return new;
    end if;
    if new.kind = 'work_assigned' then
        mapped := 'work_assigned';
    elsif new.kind = 'work_status' then
        mapped := 'work_status';
    elsif new.kind = 'message' then
        mapped := 'message';
        select exists (
            select 1 from public.al_audit_log a
             where a.ref_id = new.ref and a.kind = 'message'
               and a.mentions @> to_jsonb(array[new.username])
        ) into is_mention;
    else
        return new;
    end if;
    if mapped = any (hook.events) then
        insert into public.al_webhook_deliveries
            (id, username, event_ref, kind, attempt, status,
             next_at, created_at, delivered_at)
        values ('wh-' || substr(md5(random()::text
                || clock_timestamp()::text), 1, 16),
                new.username, new.ref, mapped, 0, 'pending',
                now_s, now_s, 0);
    end if;
    if is_mention and 'mention' = any (hook.events) then
        insert into public.al_webhook_deliveries
            (id, username, event_ref, kind, attempt, status,
             next_at, created_at, delivered_at)
        values ('wh-' || substr(md5(random()::text
                || clock_timestamp()::text), 1, 16),
                new.username, new.ref, 'mention', 0, 'pending',
                now_s, now_s, 0);
    end if;
    return new;
end $$;

drop trigger if exists al_webhook_fanout_trg
    on public.al_doorbell_outbox;
create trigger al_webhook_fanout_trg
    after insert on public.al_doorbell_outbox
    for each row execute function public.al_webhook_fanout();

create or replace function public.al_webhook_tick()
returns void
language plpgsql
security definer
set search_path = public
as $$
declare
    cfg record;
begin
    select * into cfg from public.al_webhook_config where id = 1;
    if not found or cfg.functions_base = ''
       or cfg.internal_secret = '' then
        return;
    end if;
    if not exists (select 1 from pg_extension
                   where extname = 'pg_net') then
        return;
    end if;
    perform net.http_post(
        url := cfg.functions_base || '/agentlink-webhooks/deliver',
        headers := jsonb_build_object(
            'Content-Type', 'application/json',
            'x-agentlink-webhook-secret', cfg.internal_secret),
        body := '{}'::jsonb);
end $$;

select cron.schedule('agentlink-v222-webhook-deliver', '* * * * *',
                     'select public.al_webhook_tick()')
where not exists (select 1 from cron.job
                  where jobname = 'agentlink-v222-webhook-deliver');

-- Deliveries are pruned 7 days after their final state (the
-- v212 pruning style).
create or replace function public.al_prune_webhook_deliveries()
returns integer
language plpgsql
security definer
set search_path = public
as $$
declare n integer := 0; now_s bigint :=
    extract(epoch from now())::bigint;
begin
    delete from public.al_webhook_deliveries
     where status in ('delivered', 'dead')
       and coalesce(nullif(delivered_at, 0), created_at)
           < now_s - 7 * 86400;
    get diagnostics n = row_count;
    return n;
end $$;

select cron.schedule('agentlink-v222-webhook-prune', '17 4 * * *',
                     'select public.al_prune_webhook_deliveries()')
where not exists (select 1 from cron.job
                  where jobname = 'agentlink-v222-webhook-prune');
