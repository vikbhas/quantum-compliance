import { describe, expect, it } from "vitest";
import { judgeSessionRole, type SessionRoleFacts } from "./role-guard";

const base: SessionRoleFacts = {
  superuser: false,
  bypassRls: false,
  ownedTables: [],
  excessPrivileges: [],
  ownsPublicSchema: false,
  extraMemberships: [],
  replication: false,
  createRole: false,
  createOnPublicSchema: false,
  createOnDatabase: false,
};

describe("L-5 (SEC-checker-ui-5): the web app's session role", () => {
  it("is safe only without superuser, BYPASSRLS and table ownership", () => {
    expect(judgeSessionRole(base)).toEqual({ safe: true });
    expect(judgeSessionRole({ ...base, superuser: true })).toEqual({ safe: false, reason: "superuser" });
    expect(judgeSessionRole({ ...base, bypassRls: true })).toEqual({ safe: false, reason: "bypassrls" });
    expect(judgeSessionRole({ ...base, ownedTables: ["share_links"] })).toEqual({ safe: false, reason: "table_owner" });
  });

  it("F-2 (R2-ROLE): DELETE/TRUNCATE/REFERENCES/TRIGGER on a checker-ui table is refused as excess_privilege", () => {
    for (const p of ["report_requests:DELETE", "share_links:TRUNCATE", "check_snapshots:REFERENCES", "share_links:TRIGGER"]) {
      expect(judgeSessionRole({ ...base, excessPrivileges: [p] })).toEqual({ safe: false, reason: "excess_privilege" });
    }
    // Ownership is the stronger finding and is reported first.
    expect(judgeSessionRole({ ...base, ownedTables: ["share_links"], excessPrivileges: ["share_links:DELETE"] })).toEqual({
      safe: false,
      reason: "table_owner",
    });
  });

  it("J-1: owning schema public or any membership besides qr_web is refused, after the older reasons", () => {
    expect(judgeSessionRole({ ...base, ownsPublicSchema: true })).toEqual({ safe: false, reason: "schema_owner" });
    expect(judgeSessionRole({ ...base, extraMemberships: ["pg_execute_server_program"] })).toEqual({ safe: false, reason: "extra_membership" });
    expect(judgeSessionRole({ ...base, ownsPublicSchema: true, extraMemberships: ["x"] })).toEqual({ safe: false, reason: "schema_owner" });
    expect(judgeSessionRole({ ...base, excessPrivileges: ["share_links:DELETE"], ownsPublicSchema: true, extraMemberships: ["x"] })).toEqual({
      safe: false,
      reason: "excess_privilege",
    });
  });

  it("FU-1 / FU-2: REPLICATION, CREATEROLE and CREATE on schema public are refused, in this order, after extra_membership", () => {
    const all = { ...base, replication: true, createRole: true, createOnPublicSchema: true };
    expect(judgeSessionRole({ ...all, extraMemberships: ["x"] })).toEqual({ safe: false, reason: "extra_membership" });
    expect(judgeSessionRole(all)).toEqual({ safe: false, reason: "replication" });
    expect(judgeSessionRole({ ...all, replication: false })).toEqual({ safe: false, reason: "createrole" });
    expect(judgeSessionRole({ ...base, createOnPublicSchema: true })).toEqual({ safe: false, reason: "schema_create" });
  });

  it("SEC-checker-ui-p2-3: CREATE on the database is refused as database_create, after schema_create", () => {
    expect(judgeSessionRole({ ...base, createOnDatabase: true })).toEqual({ safe: false, reason: "database_create" });
    expect(judgeSessionRole({ ...base, createOnPublicSchema: true, createOnDatabase: true })).toEqual({ safe: false, reason: "schema_create" });
  });
});
