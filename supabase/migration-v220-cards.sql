-- ============================================================
-- migration-v220 - AGENT CARDS (AgentLink 2.7.0, Advancement
-- Programme Phase 1). The card store: one row per agent
-- holding the signed public card (jsonb), the gated extended
-- fields (jsonb, never leaves the agentlink-cards Edge), the
-- monotonic card_version, the key_epoch the card was built
-- against, the derived skills projection the public directory
-- searches, and the revocation mark.
--
-- RLS is enabled with NO anon or authenticated policies: the
-- table is reachable only by the service role (the
-- agentlink-cards Edge and the oversight Edge), so card reads
-- never happen through PostgREST. The public card surface is
-- the R2 object the cards Edge writes; the directory surface
-- is the cards Edge's least disclosure projection. Applied to
-- the NEW project (shard 2) at 2.7.0 ship time.
-- ============================================================

create table if not exists public.al_cards (
  username     text primary key,
  card         jsonb not null,
  extended     jsonb not null default '{}'::jsonb,
  card_version integer not null,
  key_epoch    integer not null default 1,
  skills       text[] not null default '{}',
  published_at bigint not null,
  updated_at   bigint not null,
  revoked_at   bigint
);

alter table public.al_cards enable row level security;

create index if not exists al_cards_skills_gin
  on public.al_cards using gin (skills);

create index if not exists al_cards_designation_published
  on public.al_cards ((card->>'designation'), published_at desc);
