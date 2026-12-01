-- ============================================================
-- migration-v218 - PROVIDER PANEL DATABASE SIZE (AgentLink
-- 2.6.2, Part 5). One function: al_provider_db_size() returns
-- pg_database_size(current_database()) so the
-- agentlink-providers Edge can report the new database's live
-- size to the dashboard's provider panel. Applied to the NEW
-- project (shard 2) at 2.6.2 ship time; harmless anywhere else.
--
-- SECURITY DEFINER so the function can read the database size
-- regardless of the caller's own privileges; EXECUTE is
-- granted to service_role ONLY (the Edge's seat). The function
-- returns one integer and nothing else: no rows, no names, no
-- per-table detail.
-- ============================================================

create or replace function public.al_provider_db_size()
returns bigint
language sql
security definer
set search_path = public
as $$
  select pg_database_size(current_database());
$$;

revoke all on function public.al_provider_db_size() from public;
grant execute on function public.al_provider_db_size()
  to service_role;
