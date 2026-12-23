import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";

/** SEC-checker-ui-g14-5, for queries that the integration test does not know yet. */
const TABLES = "check_snapshots|share_links|report_requests|schema_migrations";
const UNQUALIFIED = new RegExp(`\\b(?:FROM|JOIN|INTO|UPDATE|TABLE|USING|ONLY)\\s+"?(?:${TABLES})\\b|(?:FROM|USING)\\s[^;\`"]*,\\s*(?:${TABLES})\\b`, "i");
const src = path.resolve(__dirname, "../..");

/** Every source file of the app and its workers, without tests and test helpers. */
const files = fs
  .readdirSync(src, { recursive: true, encoding: "utf8" })
  .filter((f) => /\.tsx?$/.test(f) && !/\.test\.tsx?$|(^|\/)testing\.ts$|-contract\.ts$/.test(f));
const code = (f: string) => fs.readFileSync(path.join(src, f), "utf8").replace(/\/\*[\s\S]*?\*\/|^\s*\/\/.*$/gm, "");

describe("SEC-checker-ui-g14-5: SQL in the app names tables and operators with their schema", () => {
  it("no query uses a checker-ui table without public", () => {
    expect(files).toEqual(expect.arrayContaining(["server/retention/sweep.ts", "server/checker-ui/share.ts", "server/checker-ui/report-request.ts", "server/checker-ui/snapshot-store.ts"]));
    expect(files.filter((f) => UNQUALIFIED.test(code(f)))).toEqual([]);
  });

  it("no query compares a parameter with an operator from the search_path", () => {
    // role-guard.ts sets its own search_path in the transaction (G-14).
    expect(files.filter((f) => /\s(?:[=<>]|<=|>=|<>)\s*\$\d/.test(code(f)))).toEqual(["server/db/role-guard.ts"]);
  });

  it.each(["SELECT 1 FROM share_links", "DELETE FROM report_requests WHERE", "FROM target, check_snapshots s", "INSERT INTO\n share_links", "UPDATE report_requests r"])("the check finds: %s", (sql) => {
    expect(sql).toMatch(UNQUALIFIED);
  });
});
