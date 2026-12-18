import type { Queryable } from "./pool";

/**
 * SEC-checker-ui-5 (fix L-5): the web app must run as a least-privilege role (qr_web), never as
 * a table owner (or a member of one, F-2), a superuser, a role with BYPASSRLS, or a role holding
 * DELETE/TRUNCATE/REFERENCES/TRIGGER on a checker-ui table (F-2: e.g. pg_write_all_data or qr_maintenance). Any of those would skip the RLS policies
 * and the grants in db/roles.sql without any error. Checked once at startup in production.
 */
export const CHECKER_UI_TABLES = ["check_snapshots", "share_links", "report_requests", "schema_migrations"] as const;
/** F-2: privileges qr_web never holds on a checker-ui table (db/roles.sql grants SELECT/INSERT/UPDATE only). */
export const EXCESS_PRIVILEGES = ["DELETE", "TRUNCATE", "REFERENCES", "TRIGGER"] as const;

export interface SessionRoleFacts {
  superuser: boolean;
  bypassRls: boolean;
  /**
   * Checker-ui tables whose owner role the session role is a member of, directly or indirectly,
   * with or without INHERIT (F-2: a NOINHERIT member can still SET ROLE to the owner).
   */
  ownedTables: string[];
  /** F-2: `table:PRIVILEGE` pairs from EXCESS_PRIVILEGES that the session role holds (any route: grant, membership, pg_write_all_data). */
  excessPrivileges: string[];
}

export type RoleVerdict = { safe: true } | { safe: false; reason: "superuser" | "bypassrls" | "table_owner" | "excess_privilege" };

export function judgeSessionRole(f: SessionRoleFacts): RoleVerdict {
  if (f.superuser) return { safe: false, reason: "superuser" };
  if (f.bypassRls) return { safe: false, reason: "bypassrls" };
  if (f.ownedTables.length > 0) return { safe: false, reason: "table_owner" };
  if (f.excessPrivileges.length > 0) return { safe: false, reason: "excess_privilege" };
  return { safe: true };
}

export async function sessionRoleFacts(db: Queryable): Promise<SessionRoleFacts> {
  const { rows } = await db.query<{ superuser: boolean; bypass_rls: boolean; owned: string[] | null; excess: string[] | null }>(
    `SELECT r.rolsuper AS superuser, r.rolbypassrls AS bypass_rls,
       (SELECT array_agg(c.relname::text ORDER BY c.relname)
          FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
         WHERE n.nspname = 'public' AND c.relname = ANY($1::text[])
           AND pg_has_role(current_user, c.relowner, 'MEMBER')) AS owned,
       (SELECT array_agg(c.relname::text || ':' || p.priv ORDER BY c.relname, p.priv)
          FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
          CROSS JOIN unnest($2::text[]) AS p(priv)
         WHERE n.nspname = 'public' AND c.relname = ANY($1::text[])
           AND has_table_privilege(current_user, c.oid, p.priv)) AS excess
     FROM pg_roles r WHERE r.rolname = current_user`,
    [[...CHECKER_UI_TABLES], [...EXCESS_PRIVILEGES]],
  );
  // current_user always has a pg_roles row.
  const row = rows[0]!;
  return { superuser: row.superuser, bypassRls: row.bypass_rls, ownedTables: row.owned ?? [], excessPrivileges: row.excess ?? [] };
}

export async function checkSessionRole(db: Queryable): Promise<RoleVerdict> {
  return judgeSessionRole(await sessionRoleFacts(db));
}
