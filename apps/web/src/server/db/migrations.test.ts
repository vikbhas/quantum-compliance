import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { MIGRATION_FILE, listMigrations } from "./migrate";
import { FORBIDDEN_COLUMN, countCreateTables, lintSql, parseTables as tables, securityDefinerProblems, stripSqlComments } from "./migration-lint";

const DB_DIR = path.resolve(__dirname, "../../../../../db");
const MIGRATIONS = path.join(DB_DIR, "migrations");

describe("migration lint (plan §3: every table has a retention header and expires_at)", () => {
  const files = listMigrations(MIGRATIONS);

  it("finds the migrations, in order, with valid names", () => {
    expect(files).toContain("0001_checker_ui.sql");
    expect([...files].sort()).toEqual(files);
    for (const f of files) expect(f).toMatch(MIGRATION_FILE);
  });

  it("every CREATE TABLE has a '-- retention:' header and an expires_at timestamptz NOT NULL column", () => {
    let count = 0;
    for (const f of files) {
      for (const t of tables(fs.readFileSync(path.join(MIGRATIONS, f), "utf8"))) {
        count++;
        expect(t.header, `${f}: ${t.name}`).toMatch(/-- retention: \S/);
        expect(t.body, `${f}: ${t.name}`).toMatch(/\bexpires_at timestamptz NOT NULL\b/);
      }
    }
    expect(count).toBeGreaterThanOrEqual(3);
  });

  it("E1 / L-8: RLS is enabled on every table, and roles.sql revokes it from PUBLIC and from anon/authenticated", () => {
    const roles = fs.readFileSync(path.join(DB_DIR, "roles.sql"), "utf8");
    const anonRevoke = /'REVOKE ALL ON ([^']*) FROM %I'/.exec(roles)?.[1] ?? "";
    for (const f of files) {
      const sql = fs.readFileSync(path.join(MIGRATIONS, f), "utf8");
      for (const t of tables(sql)) {
        expect(sql, t.name).toContain(`ALTER TABLE ${t.name} ENABLE ROW LEVEL SECURITY;`);
        expect(roles, t.name).toMatch(new RegExp(`REVOKE ALL ON [^;]*\\b${t.name}\\b[^;]*FROM PUBLIC`));
        expect(anonRevoke.split(/,\s*/), `${t.name} in the anon/authenticated revoke list`).toContain(t.name);
      }
    }
    expect(roles).toMatch(/ARRAY\['anon', 'authenticated'\]/);
    // No password or LOGIN with a secret in the repository.
    expect(roles).not.toMatch(/\bPASSWORD\b|CREATE ROLE \w+ (WITH )?LOGIN/);
  });

  it("L-8 / F-6 / J-2: the default privileges live in default-privileges.sql (applied before any migration), not in roles.sql", () => {
    const defaults = stripSqlComments(fs.readFileSync(path.join(DB_DIR, "default-privileges.sql"), "utf8"));
    expect(defaults).toMatch(/ARRAY\['anon', 'authenticated'\]/);
    for (const kind of ["TABLES", "FUNCTIONS", "SEQUENCES"]) {
      expect(defaults).toContain(`'ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON ${kind} FROM %I'`);
    }
    // Plan change request 12: PUBLIC's built-in EXECUTE can only be removed by the global form.
    expect(defaults).toMatch(/^ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;$/m);
    expect(defaults).not.toMatch(/\bGRANT\b/);
    expect(stripSqlComments(fs.readFileSync(path.join(DB_DIR, "roles.sql"), "utf8"))).not.toMatch(/DEFAULT PRIVILEGES/);
  });

  it("M-1(e): no table stores an email address or marketing consent", () => {
    for (const f of files) {
      const sql = fs.readFileSync(path.join(MIGRATIONS, f), "utf8");
      for (const t of tables(sql)) {
        const columns = t.body
          .split("\n")
          .map((l) => /^\s*([a-z_]+)\s/.exec(l)?.[1])
          .filter((c): c is string => Boolean(c) && c !== "CHECK");
        for (const c of columns) expect(c, `${f}: ${t.name}.${c}`).not.toMatch(FORBIDDEN_COLUMN);
      }
      const code = sql.replace(/--.*$/gm, "");
      expect(code, f).not.toMatch(/\bemail_leads\b|\bmarketing_consent\b|\bemail\b/);
    }
  });

  it("M-1(b): qr_web is granted DELETE on no table", () => {
    const roles = fs.readFileSync(path.join(DB_DIR, "roles.sql"), "utf8");
    for (const grant of roles.matchAll(/GRANT ([^;]*?) ON ([^;]*?) TO ([^;]*);/g)) {
      if (/\bqr_web\b/.test(grant[3]!)) expect(grant[1], grant[0]).not.toMatch(/DELETE|ALL/);
    }
  });

  it("F-5 (TE-checker-ui-r2-2): every migration and roles.sql passes the lint; parsed tables == CREATE TABLE count", () => {
    for (const f of files) {
      const sql = fs.readFileSync(path.join(MIGRATIONS, f), "utf8");
      expect(lintSql(sql), f).toEqual([]);
      expect(tables(sql).length, f).toBe(countCreateTables(sql));
    }
    expect(securityDefinerProblems(fs.readFileSync(path.join(DB_DIR, "roles.sql"), "utf8"))).toEqual([]);
  });

  // The 8 forms from the TE round-2 proof (tests/adversarial/round-2/migration-lint.test.ts, moved here):
  // each is now parsed (name normalised) and linted, so a bare table without header/expires_at fails.
  it.each([
    ["IF NOT EXISTS", "CREATE TABLE IF NOT EXISTS scanner_findings (\n  id uuid\n);"],
    ["schema-qualified", "CREATE TABLE public.scanner_findings (\n  id uuid\n);"],
    ["lower-case keyword", "create table scanner_findings (\n  id uuid\n);"],
    ["quoted identifier", 'CREATE TABLE "scanner_findings" (\n  id uuid\n);'],
    ["digit in name", "CREATE TABLE scan2_findings (\n  id uuid\n);"],
    ["indented closing paren", "CREATE TABLE scanner_findings (\n  id uuid\n  );"],
    ["table options after )", "CREATE TABLE scanner_findings (\n  id uuid\n) WITH (fillfactor = 90);"],
    ["UNLOGGED", "CREATE UNLOGGED TABLE scanner_findings (\n  id uuid\n);"],
  ])("F-5 / TE-checker-ui-r2-2: a table written as %s is parsed and linted", (_name, sql) => {
    const parsed = tables(sql);
    expect(parsed).toHaveLength(1);
    expect(parsed[0]!.name).toMatch(/^scan(ner|2)_findings$/);
    expect(countCreateTables(sql)).toBe(1);
    const problems = lintSql(sql);
    expect(problems.join("\n")).toMatch(/retention/);
    expect(problems.join("\n")).toMatch(/expires_at/);
    expect(problems.join("\n")).toMatch(/ROW LEVEL SECURITY/);
    // The same table written correctly passes.
    const good = `-- retention: 1 day\n${sql.replace("id uuid", "id uuid,\n  expires_at timestamptz NOT NULL")}\nALTER TABLE ${parsed[0]!.name} ENABLE ROW LEVEL SECURITY;`;
    expect(lintSql(good), good).toEqual([]);
  });

  it.each([
    ["GLOBAL TEMPORARY", "-- retention: 1 day\nCREATE GLOBAL TEMPORARY TABLE t1 (\n  expires_at timestamptz NOT NULL\n);"],
    ["LOCAL TEMP", "-- retention: 1 day\nCREATE LOCAL TEMP TABLE t1 (\n  expires_at timestamptz NOT NULL\n);"],
    ["mixed-case expires_at type", "-- retention: 1 day\nCreate Table T1 (\n  EXPIRES_AT TIMESTAMPTZ not null\n);"],
  ])("F-5: %s is parsed", (_n, sql) => {
    expect(tables(sql)).toHaveLength(1);
    expect(lintSql(`${sql}\nALTER TABLE t1 ENABLE ROW LEVEL SECURITY;`)).toEqual([]);
  });

  it("F-5: a CREATE TABLE the parser cannot read makes the lint fail (count mismatch)", () => {
    for (const sql of ["CREATE TABLE odd_one AS SELECT 1;", "CREATE TABLE partition_child PARTITION OF parent FOR VALUES IN (1);"]) {
      expect(countCreateTables(sql)).toBe(1);
      expect(tables(sql)).toHaveLength(0);
      expect(lintSql(sql).join("\n"), sql).toMatch(/unparsed CREATE TABLE/);
    }
  });

  it("F-5: malformed input fails closed (unclosed column list, SECURITY DEFINER outside a routine, unterminated quote)", () => {
    expect(lintSql("-- retention: 1 day\nCREATE TABLE t (\n  expires_at timestamptz NOT NULL\n").join("\n")).toMatch(/unparsed CREATE TABLE/);
    expect(securityDefinerProblems("SELECT 'x';\nSECURITY DEFINER;")[0]).toMatch(/outside a CREATE\/ALTER FUNCTION/);
    expect(securityDefinerProblems("CREATE FUNCTION f() RETURNS text LANGUAGE sql SECURITY DEFINER AS 'unterminated")).toHaveLength(1);
    expect(securityDefinerProblems("CREATE FUNCTION f() RETURNS int LANGUAGE sql SECURITY DEFINER AS $$ SELECT 1")).toHaveLength(1);
    expect(tables("CREATE TABLE q (\n  note text DEFAULT ')' ,\n  expires_at timestamptz NOT NULL\n);")[0]!.body).toContain("expires_at");
    expect(tables("CREATE TABLE q (\n  note text DEFAULT 'unterminated\n);")).toHaveLength(0);
  });

  it("F-5: comments are ignored: a commented-out CREATE TABLE is neither counted nor parsed", () => {
    const sql = "-- CREATE TABLE ghost (\n--   id int\n-- );\n/* CREATE TABLE ghost2 (\n id int\n); */\nSELECT 1;";
    expect(countCreateTables(sql)).toBe(0);
    expect(tables(sql)).toHaveLength(0);
    expect(stripSqlComments("a -- b\nc /* d\ne */ f")).toBe("a     \nc     \n     f");
  });

  it("F-5 / SEC-checker-ui-r2-3: SECURITY DEFINER without SET search_path fails; with it passes", () => {
    const bad = "CREATE FUNCTION f() RETURNS int LANGUAGE sql SECURITY DEFINER AS $$ SELECT 1 $$;";
    const good = "CREATE OR REPLACE FUNCTION f() RETURNS int LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, public AS $$ SELECT 1 $$;";
    const alter = "ALTER FUNCTION f() SECURITY DEFINER;";
    const proc = "create procedure p() language sql security definer as $$ select 1 $$;";
    expect(securityDefinerProblems(bad)).toHaveLength(1);
    expect(lintSql(bad).join("\n")).toMatch(/SECURITY DEFINER/);
    expect(securityDefinerProblems(good)).toEqual([]);
    expect(securityDefinerProblems(alter)).toHaveLength(1);
    expect(securityDefinerProblems(proc)).toHaveLength(1);
    // Each function is judged on its own: a later safe function does not excuse an earlier one.
    expect(securityDefinerProblems(`${bad}\n${good}`)).toHaveLength(1);
    // SECURITY INVOKER and a comment mentioning SECURITY DEFINER are fine.
    expect(securityDefinerProblems("CREATE FUNCTION g() RETURNS int LANGUAGE sql SECURITY INVOKER AS 'SELECT 1';\n-- SECURITY DEFINER")).toEqual([]);
  });

  it("the lint parser sees a missing header", () => {
    expect(tables("CREATE TABLE x (\n  a int\n);")[0]?.header).toBe("");
    expect(tables("-- retention: 1 day\nCREATE TABLE x (\n  expires_at timestamptz NOT NULL\n);")[0]?.header).toBe("-- retention: 1 day");
  });
});
