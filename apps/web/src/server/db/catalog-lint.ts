import { FORBIDDEN_COLUMN } from "./migration-lint";
import type { Queryable } from "./pool";

/**
 * J-4 (TE-checker-ui-r3-2): schema rules checked in the PostgreSQL catalog of a migrated database, in
 * every non-system schema, so they hold however a migration was written:
 *  - every table has RLS on and an `expires_at timestamptz NOT NULL` column (public.schema_migrations,
 *    which holds no personal data, is the only exception);
 *  - no foreign table and no materialized view (neither supports RLS);
 *  - every view runs with security_invoker (otherwise it reads as its owner and skips RLS);
 *  - no column name that suggests an address, marketing consent or lead (M-1(e));
 *  - every SECURITY DEFINER routine pins its search_path.
 * Objects that belong to an extension are ignored. Used by catalog-lint.int.test.ts.
 */
const CATALOG_PROBLEMS = `
WITH rel AS (
  SELECT c.oid, c.relkind, c.relrowsecurity, c.reloptions, n.nspname || '.' || c.relname AS name
    FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
   WHERE n.nspname !~ '^pg_' AND n.nspname <> 'information_schema'
     AND c.relkind IN ('r', 'p', 'v', 'm', 'f')
     AND NOT EXISTS (SELECT 1 FROM pg_depend d
                      WHERE d.classid = 'pg_class'::regclass AND d.objid = c.oid AND d.deptype = 'e')
), tbl AS (
  SELECT * FROM rel WHERE relkind IN ('r', 'p') AND name <> 'public.schema_migrations'
)
SELECT name || ': row level security is off' AS problem FROM tbl WHERE NOT relrowsecurity
UNION ALL
SELECT name || ': no expires_at timestamptz NOT NULL' FROM tbl
 WHERE NOT EXISTS (SELECT 1 FROM pg_attribute a
                    WHERE a.attrelid = tbl.oid AND a.attname = 'expires_at' AND NOT a.attisdropped
                      AND a.atttypid = 'timestamptz'::regtype AND a.attnotnull)
UNION ALL
SELECT name || ': foreign table' FROM rel WHERE relkind = 'f'
UNION ALL
SELECT name || ': materialized view' FROM rel WHERE relkind = 'm'
UNION ALL
SELECT name || ': view without security_invoker' FROM rel
 WHERE relkind = 'v'
   AND NOT EXISTS (SELECT 1 FROM pg_options_to_table(rel.reloptions) o
                    WHERE o.option_name = 'security_invoker' AND o.option_value::boolean)
UNION ALL
SELECT rel.name || '.' || a.attname || ': forbidden column name'
  FROM rel JOIN pg_attribute a ON a.attrelid = rel.oid
 WHERE a.attnum > 0 AND NOT a.attisdropped AND a.attname ~* $1::text
UNION ALL
SELECT n.nspname || '.' || p.proname || '(' || pg_get_function_identity_arguments(p.oid) || '): SECURITY DEFINER without a pinned search_path'
  FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
 WHERE p.prosecdef AND n.nspname !~ '^pg_' AND n.nspname <> 'information_schema'
   AND NOT EXISTS (SELECT 1 FROM unnest(p.proconfig) cfg WHERE cfg LIKE 'search_path=%')
   AND NOT EXISTS (SELECT 1 FROM pg_depend d
                    WHERE d.classid = 'pg_proc'::regclass AND d.objid = p.oid AND d.deptype = 'e')
 ORDER BY 1`;

/** Every violation as "schema.object: problem", sorted; an empty array means the schema passes. */
export async function catalogProblems(db: Queryable): Promise<string[]> {
  const { rows } = await db.query<{ problem: string }>(CATALOG_PROBLEMS, [FORBIDDEN_COLUMN.source]);
  return rows.map((r) => r.problem);
}
