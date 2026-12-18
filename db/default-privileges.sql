-- Default privileges for objects created LATER (threat E1; fixes L-8, F-6, J-2).
-- Idempotent. `npm run db:migrate` applies it on every run inside the migration transaction, BEFORE
-- schema_migrations and before any migration: PostgreSQL applies default privileges only to objects
-- created afterwards, so on a fresh database a later position would leave every object of
-- migrations 0002+ open (J-2). Grants, revokes by name and policies are in db/roles.sql.
-- They bind only objects created by the role that runs this file, so every migration must run as
-- that role.
-- FU-2: always call pg_catalog.format(...), for the reason given in db/roles.sql.

-- Supabase grants every new table (views included), function and sequence in "public" to
-- anon/authenticated by default privileges. Take that away, so objects of later migrations (Scanner)
-- are never exposed to PostgREST by accident.
DO $$
DECLARE
  r text;
BEGIN
  FOREACH r IN ARRAY ARRAY['anon', 'authenticated'] LOOP
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = r) THEN
      EXECUTE pg_catalog.format('ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON TABLES FROM %I', r);
      EXECUTE pg_catalog.format('ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON FUNCTIONS FROM %I', r);
      EXECUTE pg_catalog.format('ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON SEQUENCES FROM %I', r);
    END IF;
  END LOOP;
END
$$;

-- PostgreSQL grants EXECUTE on every new function to PUBLIC. This must be the GLOBAL form: a
-- per-schema "ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ... FROM PUBLIC" cannot remove a
-- privilege that is granted globally and is a no-op (plan change request 12).
-- J-7 / FU-3: it covers the functions OWNED BY the role that ran this file, in every schema, and
-- extension functions only if that role owns them. A trusted extension created by a non-superuser
-- has functions owned by the bootstrap superuser: they stay executable by PUBLIC (anon and qr_web
-- included), so see ADR 0003 section 1 before a migration creates an extension.
-- A function of its own that the app needs must be granted explicitly in its migration (GRANT
-- EXECUTE ON FUNCTION name(args) TO qr_web). Re-granting a default to PUBLIC is no way back: the
-- next run revokes it.
-- FU-3: the per-schema revokes above do not undo a GLOBAL default grant to anon/authenticated (G-13).
ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
