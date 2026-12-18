import { describe, expect, it } from "vitest";
import { judgeSessionRole } from "./role-guard";

const base = { superuser: false, bypassRls: false, ownedTables: [] as string[], excessPrivileges: [] as string[] };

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
});
