-- Least-privilege roles, grants and RLS policies (docs/plans/checker-ui.md §3, threat E1).
-- Idempotent: `npm run db:migrate` applies it after the migrations on every run.
-- The roles are created NOLOGIN. The operator enables login and sets the password (or maps a
-- pooler user to the role) outside the repository; no credential ever lives in this file.
--   qr_web          web app: SELECT/INSERT/UPDATE only (DELETE on no table)
--   qr_maintenance  retention sweep: SELECT/DELETE only
-- The web app refuses to serve if its session role owns a table or bypasses RLS (fix L-5).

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

-- Supabase grants every new table in "public" to anon/authenticated by default privileges.
-- SEC-checker-ui-9 (fix L-8): revoke the existing grants AND the default privileges, so tables
-- created by later migrations (Scanner) are never exposed to PostgREST by accident.
DO $$
DECLARE
  r text;
BEGIN
  FOREACH r IN ARRAY ARRAY['anon', 'authenticated'] LOOP
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = r) THEN
      EXECUTE format(
        'REVOKE ALL ON check_snapshots, share_links, report_requests, schema_migrations FROM %I', r);
      EXECUTE format('ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON TABLES FROM %I', r);
      -- F-6 (SEC-checker-ui-r2-3): the same for functions and sequences created by later migrations.
      EXECUTE format('ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON FUNCTIONS FROM %I', r);
      EXECUTE format('ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON SEQUENCES FROM %I', r);
    END IF;
  END LOOP;
END
$$;

-- F-6 (SEC-checker-ui-r2-3): PostgreSQL grants EXECUTE on every new function to PUBLIC by default.
-- Revoke that default for functions later created by the role running this file (the migration
-- owner; migrations must run as that role). This must be the GLOBAL form: a per-schema
-- "ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ... FROM PUBLIC" cannot remove a privilege
-- that is granted globally and is a no-op (PostgreSQL docs; proven by roles.int.test.ts F-6).
ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;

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
    EXECUTE format('DROP POLICY IF EXISTS qr_web_all ON %I', t);
    EXECUTE format('DROP POLICY IF EXISTS qr_web_select ON %I', t);
    EXECUTE format('CREATE POLICY qr_web_select ON %I FOR SELECT TO qr_web USING (true)', t);
    EXECUTE format('DROP POLICY IF EXISTS qr_web_insert ON %I', t);
    EXECUTE format('CREATE POLICY qr_web_insert ON %I FOR INSERT TO qr_web WITH CHECK (true)', t);
    EXECUTE format('DROP POLICY IF EXISTS qr_web_update ON %I', t);
    EXECUTE format('CREATE POLICY qr_web_update ON %I FOR UPDATE TO qr_web USING (true) WITH CHECK (true)', t);
  END LOOP;
END
$$;

DROP POLICY IF EXISTS qr_maintenance_all ON check_snapshots;
CREATE POLICY qr_maintenance_all ON check_snapshots TO qr_maintenance USING (true);
DROP POLICY IF EXISTS qr_maintenance_all ON share_links;
CREATE POLICY qr_maintenance_all ON share_links TO qr_maintenance USING (true);
DROP POLICY IF EXISTS qr_maintenance_all ON report_requests;
CREATE POLICY qr_maintenance_all ON report_requests TO qr_maintenance USING (true);
