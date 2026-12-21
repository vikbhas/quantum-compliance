import type { Db } from "./pool";

/**
 * SEC-checker-ui-5 (fix L-5): the web app must run as a least-privilege login whose only role
 * membership is qr_web. Anything else could skip the RLS policies and the grants in db/roles.sql
 * without any error. Checked once at startup in production.
 *
 * J-1: the guard judges the LOGIN (session_user), not only current_user. A login can SET ROLE to
 * every role it is a member of (with or without INHERIT) and can always RESET ROLE, so a default
 * role (ALTER ROLE ... SET role) must not hide what it can become. Instead of listing dangerous
 * roles, any membership besides qr_web is refused.
 *
 * FU-1 / FU-2: attributes and rights that need no extra membership are refused as well: REPLICATION,
 * CREATEROLE, and CREATE on schema public (the migration owner could run an object planted there).
 *
 * G-14: CREATE on the database is refused too; rights are also judged for qr_web if the login can
 * reach it; and the query runs with a pinned search_path, so neither an object left in schema public
 * nor a search_path set on the login can change its result.
 */
export const CHECKER_UI_TABLES = ["check_snapshots", "share_links", "report_requests", "schema_migrations"] as const;
/** F-2: privileges qr_web never holds on a checker-ui table (db/roles.sql grants SELECT/INSERT/UPDATE only). */
export const EXCESS_PRIVILEGES = ["DELETE", "TRUNCATE", "REFERENCES", "TRIGGER"] as const;
/** J-1: the only role the app login may be a member of (besides itself). */
export const APP_ROLE = "qr_web";

export interface SessionRoleFacts {
  /** The login, or any role it is a member of (qr_web included), is a superuser. */
  superuser: boolean;
  /** The login, or any role it is a member of (qr_web included), has BYPASSRLS. */
  bypassRls: boolean;
  /**
   * Checker-ui tables whose owner role the login or the current role is a member of, directly or
   * indirectly, with or without INHERIT (F-2: a NOINHERIT member can still SET ROLE to the owner).
   */
  ownedTables: string[];
  /** F-2: `table:PRIVILEGE` pairs from EXCESS_PRIVILEGES that the login, the current role or a reachable qr_web holds (any route). */
  excessPrivileges: string[];
  /**
   * J-1: the login is (a member of) the owner of schema public, e.g. the database owner where
   * `pg_database_owner` owns the schema (default since PostgreSQL 15): it can drop any table in it.
   */
  ownsPublicSchema: boolean;
  /** J-1: roles other than itself and qr_web that the login is a member of, directly or indirectly. */
  extraMemberships: string[];
  /** FU-1: the login, or any role it is a member of, has REPLICATION: logical decoding returns rows past RLS and grants. */
  replication: boolean;
  /** FU-2: the login, or any role it is a member of, has CREATEROLE. */
  createRole: boolean;
  /**
   * FU-2: the login, the current role or a reachable qr_web may create objects in schema public, also through PUBLIC
   * (the default of a database upgraded from PostgreSQL 14 or earlier).
   */
  createOnPublicSchema: boolean;
  /** SEC-checker-ui-p2-3: the same roles may create schemas in the database (part of GRANT ALL PRIVILEGES ON DATABASE). */
  createOnDatabase: boolean;
}

export type RoleVerdict =
  | { safe: true }
  | {
      safe: false;
      reason:
        | "superuser"
        | "bypassrls"
        | "table_owner"
        | "excess_privilege"
        | "schema_owner"
        | "extra_membership"
        | "replication"
        | "createrole"
        | "schema_create"
        | "database_create";
    };

export function judgeSessionRole(f: SessionRoleFacts): RoleVerdict {
  if (f.superuser) return { safe: false, reason: "superuser" };
  if (f.bypassRls) return { safe: false, reason: "bypassrls" };
  if (f.ownedTables.length > 0) return { safe: false, reason: "table_owner" };
  if (f.excessPrivileges.length > 0) return { safe: false, reason: "excess_privilege" };
  if (f.ownsPublicSchema) return { safe: false, reason: "schema_owner" };
  if (f.extraMemberships.length > 0) return { safe: false, reason: "extra_membership" };
  if (f.replication) return { safe: false, reason: "replication" };
  if (f.createRole) return { safe: false, reason: "createrole" };
  if (f.createOnPublicSchema) return { safe: false, reason: "schema_create" };
  if (f.createOnDatabase) return { safe: false, reason: "database_create" };
  return { safe: true };
}

export async function sessionRoleFacts(db: Db): Promise<SessionRoleFacts> {
  // pg_has_role(..., 'MEMBER') is transitive, true for the role itself, and ignores INHERIT.
  // SEC-checker-ui-p2-6: qr_web is judged because a NOINHERIT login does not hold its rights but can SET ROLE to it.
  const { rows } = await db.transaction(async (tx) => {
    // SEC-checker-ui-p2-4: must come first; the query below uses unqualified names.
    await tx.query("SET LOCAL search_path = pg_catalog, pg_temp");
    return tx.query<{
      superuser: boolean;
      bypass_rls: boolean;
      owned: string[];
      excess: string[];
      owns_schema: boolean;
      extra: string[];
      replication: boolean;
      create_role: boolean;
      schema_create: boolean;
      database_create: boolean;
    }>(
      `WITH reachable AS (
         SELECT r.rolname, r.rolsuper, r.rolbypassrls, r.rolreplication, r.rolcreaterole
           FROM pg_roles r WHERE pg_has_role(session_user, r.oid, 'MEMBER')
       ), judged(rolname) AS (
         VALUES (session_user), (current_user)
         UNION SELECT r.rolname FROM reachable r WHERE r.rolname = $3::text
       ), tables AS (
         SELECT c.oid, c.relname, c.relowner
           FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
          WHERE n.nspname = 'public' AND c.relname = ANY($1::text[])
       )
       SELECT
         (SELECT coalesce(bool_or(rolsuper), true) FROM reachable) AS superuser,
         (SELECT coalesce(bool_or(rolbypassrls), true) FROM reachable) AS bypass_rls,
         ARRAY(SELECT DISTINCT t.relname::text FROM tables t CROSS JOIN judged j
                WHERE pg_has_role(j.rolname, t.relowner, 'MEMBER') ORDER BY 1) AS owned,
         ARRAY(SELECT DISTINCT t.relname::text || ':' || p.priv
                 FROM tables t CROSS JOIN judged j CROSS JOIN unnest($2::text[]) AS p(priv)
                WHERE has_table_privilege(j.rolname, t.oid, p.priv) ORDER BY 1) AS excess,
         EXISTS (SELECT 1 FROM pg_namespace n
                  WHERE n.nspname = 'public' AND pg_has_role(session_user, n.nspowner, 'MEMBER')) AS owns_schema,
         ARRAY(SELECT r.rolname::text FROM reachable r
                WHERE r.rolname <> session_user AND r.rolname <> $3::text ORDER BY 1) AS extra,
         (SELECT coalesce(bool_or(rolreplication), true) FROM reachable) AS replication,
         (SELECT coalesce(bool_or(rolcreaterole), true) FROM reachable) AS create_role,
         EXISTS (SELECT 1 FROM judged j WHERE has_schema_privilege(j.rolname, 'public', 'CREATE')) AS schema_create,
         EXISTS (SELECT 1 FROM judged j WHERE has_database_privilege(j.rolname, current_database(), 'CREATE')) AS database_create`,
      [[...CHECKER_UI_TABLES], [...EXCESS_PRIVILEGES], APP_ROLE],
    );
  });
  // The select has no FROM clause: always exactly one row.
  const row = rows[0]!;
  return {
    superuser: row.superuser,
    bypassRls: row.bypass_rls,
    ownedTables: row.owned,
    excessPrivileges: row.excess,
    ownsPublicSchema: row.owns_schema,
    extraMemberships: row.extra,
    replication: row.replication,
    createRole: row.create_role,
    createOnPublicSchema: row.schema_create,
    createOnDatabase: row.database_create,
  };
}

export async function checkSessionRole(db: Db): Promise<RoleVerdict> {
  return judgeSessionRole(await sessionRoleFacts(db));
}
