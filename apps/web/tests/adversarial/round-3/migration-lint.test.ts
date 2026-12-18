import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { lintSql, parseTables, securityDefinerProblems } from "@/server/db/migration-lint";

/** Round 3 (test-engineer). PROOFS of TE-checker-ui-r3-2: SQL that must fail the lint but passes. */
const REAL = fs.readFileSync(path.resolve(__dirname, "../../../../../db/migrations/0001_checker_ui.sql"), "utf8");
const good = "-- retention: 1 day\nCREATE TABLE t (\n  expires_at timestamptz NOT NULL\n);\nALTER TABLE t ENABLE ROW LEVEL SECURITY;";

/** Same expressions as migrations.test.ts "M-1(e)". */
function emailLintPasses(sql: string): boolean {
  for (const t of parseTables(sql)) {
    const cols = t.body.split("\n").map((l) => /^\s*([a-z_]+)\s/.exec(l)?.[1]).filter(Boolean) as string[];
    if (cols.some((c) => /e_?mail|address|recipient$|marketing|consent$|lead/.test(c))) return false;
  }
  return !/\bemail_leads\b|\bmarketing_consent\b|\bemail\b/.test(sql.replace(/--.*$/gm, ""));
}

describe("TE-checker-ui-r3-2: lint blind spots", () => {
  it("controls: the real migration and a minimal good table pass; plain email column fails", () => {
    expect(lintSql(REAL)).toEqual([]);
    expect(lintSql(good)).toEqual([]);
    expect(emailLintPasses(REAL)).toBe(true);
    expect(emailLintPasses("ALTER TABLE t ADD COLUMN email text;")).toBe(false);
  });
  it.each([
    ["RLS disabled again later", `${good}\nALTER TABLE t DISABLE ROW LEVEL SECURITY;`],
    ["expires_at dropped later", `${good}\nALTER TABLE t DROP COLUMN expires_at;`],
    ["SELECT INTO creates a table", "SELECT * INTO findings_copy FROM report_requests;"],
    ["CREATE FOREIGN TABLE", "CREATE FOREIGN TABLE findings (id uuid) SERVER s;"],
    ["materialized view", "CREATE MATERIALIZED VIEW hosts AS SELECT host FROM check_snapshots;"],
    ["-- inside a quoted identifier hides the statement", 'SELECT 1 AS "a--b"; CREATE TABLE hidden (id uuid);'],
    ["/* inside a dollar-quoted string hides the rest of the file", "COMMENT ON TABLE t IS $$paths like src/*$$;\nCREATE TABLE hidden (id uuid);"],
  ])("PROOF: %s must be reported", (_n, sql) => {
    expect(lintSql(sql)).not.toEqual([]);
  });
  it("PROOF: SET search_path inside the function BODY does not pin it and must be reported", () => {
    const sql = "CREATE FUNCTION f() RETURNS void LANGUAGE plpgsql SECURITY DEFINER AS $$ BEGIN SET search_path = public; END $$;";
    expect(securityDefinerProblems(sql)).toHaveLength(1);
  });
  it.each([
    "ALTER TABLE report_requests ADD COLUMN email_address text;",
    "ALTER TABLE report_requests ADD COLUMN EMAIL text;",
    'ALTER TABLE report_requests ADD COLUMN "contactEmail" text;',
  ])("PROOF (M-1(e) lint): %s must be reported", (sql) => {
    expect(emailLintPasses(sql)).toBe(false);
  });
});
