import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { catalogProblems } from "./catalog-lint";
import { createTestDb, type TestDb } from "./testing";

/**
 * J-4 (TE-checker-ui-r3-2, DA A-4): the schema rules are checked on the MIGRATED database, where the
 * spelling of a statement does not matter. Every probe runs on top of the real schema in a
 * transaction that is always rolled back.
 */
let t: TestDb;
beforeAll(async () => {
  t = await createTestDb();
});
afterAll(async () => t?.drop());

async function problemsAfter(sql: string): Promise<string[]> {
  let found: string[] | undefined;
  const rollback = new Error("rollback");
  await expect(
    t.db.transaction(async (tx) => {
      await tx.query(sql);
      found = await catalogProblems(tx);
      throw rollback;
    }),
  ).rejects.toBe(rollback);
  return found!;
}

describe("J-4: catalog check of the migrated database", () => {
  it("the real migrations and roles.sql have no problem", async () => {
    expect(await catalogProblems(t.db)).toEqual([]);
  });

  // The 11 cases of TE-checker-ui-r3-2, adapted to the real tables; the text lint passes all of them.
  it.each([
    ["RLS disabled again later", "ALTER TABLE share_links DISABLE ROW LEVEL SECURITY", "public.share_links: row level security is off"],
    ["expires_at dropped later", "ALTER TABLE share_links DROP COLUMN expires_at", "public.share_links: no expires_at timestamptz NOT NULL"],
    ["SELECT INTO", "SELECT * INTO findings_copy FROM report_requests", "public.findings_copy: row level security is off"],
    [
      "CREATE FOREIGN TABLE",
      "CREATE FOREIGN DATA WRAPPER w; CREATE SERVER s FOREIGN DATA WRAPPER w; CREATE FOREIGN TABLE findings (id uuid) SERVER s",
      "public.findings: foreign table",
    ],
    ["a materialized view", "CREATE MATERIALIZED VIEW hosts AS SELECT host FROM check_snapshots", "public.hosts: materialized view"],
    ["-- inside a quoted identifier", 'SELECT 1 AS "a--b"; CREATE TABLE hidden (id uuid)', "public.hidden: row level security is off"],
    [
      "/* inside a dollar-quoted string",
      "COMMENT ON TABLE share_links IS $$paths like src/*$$;\nCREATE TABLE hidden (id uuid)",
      "public.hidden: no expires_at timestamptz NOT NULL",
    ],
    [
      "SET search_path only inside the function body",
      "CREATE FUNCTION f() RETURNS void LANGUAGE plpgsql SECURITY DEFINER AS $$ BEGIN SET search_path = public; END $$",
      "public.f(): SECURITY DEFINER without a pinned search_path",
    ],
    ["column email_address", "ALTER TABLE report_requests ADD COLUMN email_address text", "public.report_requests.email_address: forbidden column name"],
    ["column EMAIL", "ALTER TABLE report_requests ADD COLUMN EMAIL text", "public.report_requests.email: forbidden column name"],
    ['column "contactEmail"', 'ALTER TABLE report_requests ADD COLUMN "contactEmail" text', "public.report_requests.contactEmail: forbidden column name"],
  ])("TE-checker-ui-r3-2: %s is reported", async (_name, sql, problem) => {
    expect(await problemsAfter(sql)).toContain(problem);
  });

  it("a view without security_invoker is reported (it would skip RLS as its owner)", async () => {
    const view = "CREATE VIEW report_overview AS SELECT id, recipient_key, status FROM report_requests";
    const problem = "public.report_overview: view without security_invoker";
    expect(await problemsAfter(view)).toEqual([problem]);
    expect(await problemsAfter(view.replace(" AS ", " WITH (security_invoker = false) AS "))).toEqual([problem]);
  });

  it("a nullable or wrongly typed expires_at, and a table in another schema, are reported", async () => {
    const rls = (n: string) => `ALTER TABLE ${n} ENABLE ROW LEVEL SECURITY`;
    const missing = (n: string) => `${n}: no expires_at timestamptz NOT NULL`;
    expect(await problemsAfter(`CREATE TABLE a (expires_at timestamptz); ${rls("a")}`)).toEqual([missing("public.a")]);
    expect(await problemsAfter(`CREATE TABLE a (expires_at timestamp NOT NULL); ${rls("a")}`)).toEqual([missing("public.a")]);
    expect(await problemsAfter("CREATE SCHEMA scanner; CREATE TABLE scanner.schema_migrations (id int)")).toEqual([
      missing("scanner.schema_migrations"),
      "scanner.schema_migrations: row level security is off",
    ]);
  });

  it.each([
    ["a correct new table", "CREATE TABLE ok (expires_at timestamptz NOT NULL); ALTER TABLE ok ENABLE ROW LEVEL SECURITY"],
    ["a view with security_invoker", "CREATE VIEW v WITH (security_invoker = on) AS SELECT id FROM report_requests"],
    [
      "a SECURITY DEFINER function with a pinned search_path",
      "CREATE FUNCTION f() RETURNS int LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, public AS $$ SELECT 1 $$",
    ],
    // Creates views without security_invoker; they belong to the extension.
    ["an extension", "CREATE EXTENSION pg_stat_statements"],
  ])("control: %s passes", async (_name, sql) => {
    expect(await problemsAfter(sql)).toEqual([]);
  });
});
