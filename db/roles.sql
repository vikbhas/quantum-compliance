-- Least-privilege roles, grants and RLS policies (docs/plans/checker-ui.md §3, threat E1).
-- Idempotent: `npm run db:migrate` applies it after the migrations on every run.
-- The roles are created NOLOGIN. The operator enables login and sets the password (or maps a
-- pooler user to the role) outside the repository; no credential ever lives in this file.
--   qr_web          web app: granted SELECT/INSERT/UPDATE only (DELETE on no table)
--   qr_maintenance  retention sweep: granted SELECT/DELETE only
-- This file does not remove other grants to these roles, such as a DELETE granted by hand.
-- A migration owner that is not a superuser needs CREATEROLE as long as these roles do not exist.
-- The app login must be a member of qr_web only: the web app refuses one with more rights (L-5, J-1).
-- A login in no role is not refused; its queries fail with "permission denied".
-- Default privileges for later objects: db/default-privileges.sql (applied before the migrations).
-- FU-2: always call pg_catalog.format(...). It is variadic, so PostgreSQL would prefer a planted
-- public.format(text, text) and run it as the migration owner.

-- Roles are cluster-wide: tolerate a concurrent run on another database creating them first.
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'qr_web') THEN
    BEGIN
      CREATE ROLE qr_web NOLOGIN;
    EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL;
    END;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'qr_maintenance') THEN
    BEGIN
      CREATE ROLE qr_maintenance NOLOGIN;
    EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL;
    END;
  END IF;
END
$$;

REVOKE ALL ON check_snapshots, share_links, report_requests, schema_migrations FROM PUBLIC;

-- Tables that an older default privilege (Supabase) already granted to anon/authenticated: revoke by
-- name. Objects created later are covered by db/default-privileges.sql, which runs first (J-2).
DO $$
DECLARE
  r text;
BEGIN
  FOREACH r IN ARRAY ARRAY['anon', 'authenticated'] LOOP
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = r) THEN
      EXECUTE pg_catalog.format(
        'REVOKE ALL ON check_snapshots, share_links, report_requests, schema_migrations FROM %I', r);
    END IF;
  END LOOP;
END
$$;

GRANT USAGE ON SCHEMA public TO qr_web, qr_maintenance;
GRANT SELECT, INSERT, UPDATE ON check_snapshots, share_links, report_requests TO qr_web;
GRANT SELECT, DELETE ON check_snapshots, share_links, report_requests TO qr_maintenance;

-- RLS policies for the two app roles only (see Plan change request in docs/plans/checker-ui.md:
-- with RLS on and no policy at all, qr_web could not read its own tables).
-- F-2 (R2-ROLE): qr_web gets one policy per granted command (SELECT, INSERT, UPDATE) and none for
-- DELETE, so "qr_web deletes nothing" also holds at the policy layer: a qr_web member that holds
-- DELETE through another route (pg_write_all_data, a stray grant) still deletes no row.
DO $$
DECLARE
  t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['check_snapshots', 'share_links', 'report_requests'] LOOP
    EXECUTE pg_catalog.format('DROP POLICY IF EXISTS qr_web_all ON %I', t);
    EXECUTE pg_catalog.format('DROP POLICY IF EXISTS qr_web_select ON %I', t);
    EXECUTE pg_catalog.format('CREATE POLICY qr_web_select ON %I FOR SELECT TO qr_web USING (true)', t);
    EXECUTE pg_catalog.format('DROP POLICY IF EXISTS qr_web_insert ON %I', t);
    EXECUTE pg_catalog.format('CREATE POLICY qr_web_insert ON %I FOR INSERT TO qr_web WITH CHECK (true)', t);
    EXECUTE pg_catalog.format('DROP POLICY IF EXISTS qr_web_update ON %I', t);
    EXECUTE pg_catalog.format('CREATE POLICY qr_web_update ON %I FOR UPDATE TO qr_web USING (true) WITH CHECK (true)', t);
  END LOOP;
END
$$;

DROP POLICY IF EXISTS qr_maintenance_all ON check_snapshots;
CREATE POLICY qr_maintenance_all ON check_snapshots TO qr_maintenance USING (true);
DROP POLICY IF EXISTS qr_maintenance_all ON share_links;
CREATE POLICY qr_maintenance_all ON share_links TO qr_maintenance USING (true);
DROP POLICY IF EXISTS qr_maintenance_all ON report_requests;
CREATE POLICY qr_maintenance_all ON report_requests TO qr_maintenance USING (true);
