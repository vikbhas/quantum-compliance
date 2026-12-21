import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";

const repoRoot = path.resolve(__dirname, "../../../..");
const read = (rel: string) => fs.readFileSync(path.join(repoRoot, rel), "utf8");

describe("L-6 (SEC-checker-ui-7): the semgrep gate scans every committable file", () => {
  const script = read("scripts/semgrep.sh");

  it("targets come from git ls-files --cached --others --exclude-standard (untracked files included)", () => {
    expect(script).toContain("git ls-files --cached --others --exclude-standard");
    expect(script).toMatch(/xargs -0 semgrep scan/);
  });

  it("keeps the CLAUDE.md rule sets and --error", () => {
    for (const flag of ["--config p/owasp-top-ten", "--config p/secrets", "--error"]) expect(script).toContain(flag);
  });
});

describe("D-1 / D-2: ADR 0003 records the round-1 decisions and the mail launch gates", () => {
  const adr = read("docs/adr/0003-checker-ui.md");

  it("D-2: a section with every launch gate G-1 to G-6 before enabling MAIL_TRANSPORT in production", () => {
    expect(adr).toContain("Preconditions for enabling MAIL_TRANSPORT in production");
    for (let g = 1; g <= 6; g++) expect(adr).toContain(`| G-${g} |`);
  });

  it("D-1: pdf-lib risk, 7-day confirmed validity, /g status, per-client UTC-day bucket, P-RCPT, plan change request 9", () => {
    for (const needle of ["Maintenance risk", "7 days", "/g/{token}` status codes", "UTC-day bucket", "P-RCPT", "plan change request 9"]) {
      expect(adr, needle).toContain(needle);
    }
    expect(read("docs/plans/checker-ui.md")).toMatch(/^9\. \*\*Marketing consent and leads removed/m);
  });
});

describe("round 3 docs and config (verdict .reviews/checker-ui/round-2/verdict.md)", () => {
  const adr = read("docs/adr/0003-checker-ui.md");
  const readme = read("README.md");

  it("F-1(c): ADR 0003 has the share-launch preconditions G-7, G-9, G-10; README and .env.example document both new variables", () => {
    expect(adr).toContain("Preconditions for `SHARE_LINKS=enabled` in production");
    for (const g of ["G-7", "G-9", "G-10"]) expect(adr).toContain(`| ${g} |`);
    const example = read(".env.example");
    for (const name of ["SHARE_LINKS", "PRIVACY_CONTACT_EMAIL"]) {
      expect(readme, name).toMatch(new RegExp(`\\|\\s*\`${name}\`\\s*\\|`));
      expect(example, name).toMatch(new RegExp(`^#?\\s*${name}=`, "m"));
    }
    // .env.example never ships a reserved placeholder for the contact as a live value.
    expect(example).not.toMatch(/^PRIVACY_CONTACT_EMAIL=.*\.invalid/m);
  });

  it("ADR 0003 §7 has G-8 and the G-1/G-3/G-4 amendments", () => {
    expect(adr).toContain("| G-8 |");
    expect(adr).toMatch(/G-1[^\n]*local part that starts with `\+`/);
    expect(adr).toMatch(/G-3[^\n]*recipient's cap state/);
    expect(adr).toMatch(/G-4[^\n]*pseudonymous recipient code/);
  });

  it("F-10 (R2-DOCS): no doc drift on the global key TTL, unsubscribe, Redis topology, env/pool comments", () => {
    expect(adr).toMatch(/\| `report:global:\{utc-day\}` \| 1 day \|/);
    expect(adr).not.toMatch(/report:global:\{utc-day\}` \| 2 days/);
    expect(readme).not.toMatch(/report:global[^\n]*2 days|global[^\n]*counter[^\n]*2 days/i);
    expect(adr).not.toMatch(/Confirm and unsubscribe/);
    expect(read("apps/web/next.config.ts")).not.toContain("/unsubscribe");
    expect(read("apps/web/src/lib/env.ts")).not.toMatch(/\bleads\b/);
    expect(read("apps/web/src/server/db/pool.ts")).not.toMatch(/verify-full\|require/);
    for (const doc of [adr, readme]) expect(doc).toContain("Redis >= 7.0, single shard (no cluster)");
  });

  it("F-6 / J-2: README says migrations must run as the role that ran default-privileges.sql", () => {
    expect(readme).toMatch(/migrations must run as the\s+role that ran\s+`db\/default-privileges\.sql`/i);
  });

  it("F-11 (SEC-checker-ui-r2-7): CI service images (redis, postgres) are pinned by digest", () => {
    const ci = read(".github/workflows/ci.yml");
    const images = [...ci.matchAll(/^\s*image:\s*((?:redis|postgres)\S*)\s*$/gm)].map((m) => m[1]!);
    expect(images.filter((i) => i.startsWith("redis")).length).toBeGreaterThanOrEqual(2);
    for (const image of images) expect(image, image).toMatch(/@sha256:[0-9a-f]{64}$/);
  });

  it("F-12 (SEC-checker-ui-r2-5): every .gitleaks.toml allowlist regex is ^<literal>$ and the literal is a shared PQ group name", async () => {
    const { PQ_KEX_GROUPS } = await import("@quantumready/shared");
    const toml = read(".gitleaks.toml");
    const lists = [...toml.matchAll(/^\s*regexes\s*=\s*\[([^\]]*)\]/gm)].map((m) => m[1]!);
    expect(lists.length).toBeGreaterThanOrEqual(1);
    const entries = lists.flatMap((l) => [...l.matchAll(/'''([^']*)'''|"((?:[^"\\]|\\.)*)"|'([^']*)'/g)].map((m) => m[1] ?? m[2] ?? m[3]!));
    expect(entries.length).toBeGreaterThanOrEqual(1);
    for (const e of entries) {
      const m = /^\^([A-Za-z0-9-]+)\$$/.exec(e);
      expect(m, `${e} must be ^<literal>$ with no regex metacharacters`).not.toBeNull();
      expect(PQ_KEX_GROUPS.has(m![1]! as never), `${m![1]} must be in PQ_KEX_GROUPS`).toBe(true);
    }
    // No path- or file-wide allowlist and no stopword shortcut.
    expect(toml).not.toMatch(/^\s*(paths|stopwords|commits)\s*=/m);
  });
});

describe("follow-up J-1 to J-7 (verdict .reviews/checker-ui/round-3/verdict.md)", () => {
  const adr = read("docs/adr/0003-checker-ui.md");
  const readme = read("README.md");
  /** The text of one "### " section of the ADR. */
  const section = (title: string) => adr.split(/^### /m).find((s) => s.split("\n")[0]!.includes(title)) ?? "";

  it("J-7: ADR 0003 has G-11 (owned by the user) and G-12 next to the launches they block", () => {
    const deploy = section("Preconditions for the first public deployment");
    expect(deploy).toMatch(/^\| G-11 \|[^\n]*\*\*user\*\*/m);
    for (const needle of ["controller", "legal basis", "supervisory authority", "legal review", "PRIVACY_CONTACT_EMAIL"]) expect(deploy, needle).toContain(needle);
    for (const title of ["Share page and OG image", "Preconditions for enabling MAIL_TRANSPORT in production"]) {
      expect(section(title), title).toMatch(/^\| G-12 \|[^\n]*ML-DSA/m);
    }
    const status = /^- Status: [\s\S]*?(?=^- Date)/m.exec(adr)![0];
    expect(status).toContain(".reviews/checker-ui/round-3/verdict.md");
    expect(status).not.toContain("round 2");
  });

  it("J-7: ADR and README state the scope of the global function revoke, the explicit grant and the Supabase check", () => {
    for (const doc of [adr, readme].map((d) => d.replace(/\s+/g, " "))) {
      expect(doc).toContain("every schema");
      expect(doc).toMatch(/extension/);
      expect(doc).toContain("`GRANT EXECUTE");
      expect(doc).toMatch(/Supabase is unverified/);
      // Not an undo: the next db:migrate reverses it.
      expect(doc).not.toMatch(/GRANT EXECUTE ON FUNCTIONS TO PUBLIC/);
    }
  });

  it("J-1: README and ADR name the local PostgreSQL version that matches the CI image", () => {
    const version = /postgres:(\d+\.\d+)-alpine@/.exec(read(".github/workflows/ci.yml"))![1]!;
    for (const doc of [adr, readme]) expect(doc).toContain(`PostgreSQL ${version}`);
    for (const reason of ["schema_owner", "extra_membership"]) expect(adr).toContain(reason);
  });

  it("J-3: no current document promises 7 days for the pseudonymous code", () => {
    for (const doc of [adr, readme]) expect(doc).not.toMatch(/code[^.\n]*up to 7 days/);
    expect(adr).toContain("2026-12-v3");
  });
});

describe("follow-up pass 2: FU-1 to FU-3 (verdict .reviews/checker-ui/follow-up/verdict.md)", () => {
  const oneLine = (s: string) => s.replace(/\s+/g, " ");
  const adr = oneLine(read("docs/adr/0003-checker-ui.md"));
  const readme = oneLine(read("README.md"));
  /** The SQL file with its comment lines joined. */
  const sql = oneLine(read("db/default-privileges.sql").replace(/^-- ?/gm, ""));

  it("SEC-checker-ui-fu-3: README, ADR and the SQL comment say who owns the functions of a trusted extension", () => {
    for (const doc of [adr, readme, sql]) {
      expect(doc).toContain("trusted extension");
      expect(doc).toContain("bootstrap superuser");
      expect(doc).not.toMatch(/functions of every extension/);
    }
    expect(sql).not.toMatch(/functions of extensions this role creates/);
    for (const doc of [adr, readme]) {
      expect(doc).toContain("pg_default_acl");
      expect(doc).toMatch(/\*\*global\*\* default grant/);
    }
    // True only for functions the migration owner owns, so never a general statement.
    expect(adr).not.toMatch(/This fails closed/);
  });

  it("SEC-checker-ui-fu-3 / fu-4: ADR 0003 has gate G-13 with its three catalog rules and the open decision", () => {
    const row = /^\| G-13 \|[^\n]*$/m.exec(read("docs/adr/0003-checker-ui.md"))?.[0] ?? "";
    for (const needle of ["migration 0002", "catalog-lint.ts", "PUBLIC", "policy", '"$user"', "IN SCHEMA", "builder"]) expect(row, needle).toContain(needle);
  });

  it("SEC-checker-ui-fu-1 / fu-2: README and ADR name the new refusal reasons and the fix for a database upgraded from PostgreSQL 14", () => {
    for (const doc of [adr, readme]) {
      for (const reason of ["replication", "createrole", "schema_create"]) expect(doc, reason).toContain(`\`${reason}\``);
      expect(doc).toContain("PostgreSQL 14 or earlier");
      expect(doc).toContain("REVOKE CREATE ON SCHEMA public FROM PUBLIC");
    }
  });
});

describe("follow-up pass 3: B-1 and B-2 (verdict .reviews/checker-ui/follow-up/verdict-pass2.md)", () => {
  const oneLine = (s: string) => s.replace(/\s+/g, " ");
  const rawAdr = read("docs/adr/0003-checker-ui.md");
  const rawReadme = read("README.md");
  const adr = oneLine(rawAdr);
  const readme = oneLine(rawReadme);
  /** The gate row inside the "### " section with this title. */
  const gateRow = (title: string, gate: string) => {
    const section = rawAdr.split(/^### /m).find((s) => s.split("\n")[0]!.includes(title)) ?? "";
    return new RegExp(`^\\| ${gate} \\|[^\\n]*$`, "m").exec(section)?.[0] ?? "";
  };

  it("B-1, updated by G-14: README says which guard checks cover the login, the current role and a reachable qr_web", () => {
    expect(readme).toMatch(/the login, the current role and `qr_web`\W[^.]*can reach it[^.]*excess table privileges[^.]*CREATE on schema `public`[^.]*CREATE on the database/);
    expect(readme).not.toMatch(/the login and the current role only|granted to `qr_web` itself is not detected/);
    expect(readme).not.toMatch(/could switch to for superuser, BYPASSRLS, ownership[^.]*excess table privileges/);
  });

  it("B-2: README and ADR give the PostgreSQL 14 upgrade steps in an order that keeps db:migrate working", () => {
    for (const [name, doc] of [["adr", adr], ["readme", readme]] as const) {
      const steps = doc.slice(doc.indexOf("**Database upgraded from PostgreSQL 14 or earlier:**"));
      const order = ["REVOKE CREATE ON SCHEMA public FROM PUBLIC", "GRANT CREATE ON SCHEMA public TO", "\\dn+ public", "owners", "estart the app"];
      const at = order.map((needle) => steps.indexOf(needle));
      expect(at, name).not.toContain(-1);
      expect(at, name).toEqual([...at].sort((a, b) => a - b));
      for (const needle of ["permission denied for schema public", "\\l+", "only prints a warning"]) expect(steps, `${name}: ${needle}`).toContain(needle);
    }
  });

  it("B-2: the README query lists the objects in public and pins search_path first; the ADR links to it", () => {
    const query = [...rawReadme.matchAll(/```sql\n([\s\S]*?)```/g)].map((m) => m[1]!).find((s) => s.includes("pg_describe_object")) ?? "";
    expect(query.split("\n")[0]!.trim()).toBe("SET search_path = pg_catalog, pg_temp;");
    expect(adr).toContain("](../../README.md#checker-ui-share-links-and-the-pdf-report-module-1)");
  });

  it("G-14 blocks the first production deployment and G-13 has the catalog search_path and the preflight decision", () => {
    const g14 = gateRow("Preconditions for the first public deployment", "G-14");
    for (const needle of ["migrate.ts", "role-guard.ts", "search_path", "schema_migrations", "CREATE on the database", "`qr_web`", "builder"]) expect(g14, needle).toContain(needle);
    const g13 = gateRow("Preconditions for migration 0002", "G-13");
    for (const needle of ["(d)", "pins `search_path`", "(e)", "preflight", "Supabase staging"]) expect(g13, needle).toContain(needle);
  });
});

describe("follow-up pass 3: statements about the app login, the refusal and the tables match the code", () => {
  const oneLine = (s: string) => s.replace(/\s+/g, " ");
  /** Comment markers removed, so a claim that spans comment lines is matched too. */
  const comments = (rel: string) => oneLine(read(rel).replace(/^(--|#) ?/gm, ""));
  const adr = oneLine(read("docs/adr/0003-checker-ui.md"));
  const readme = oneLine(read("README.md"));
  const changelog = oneLine(read("CHANGELOG.md"));
  const roles = comments("db/roles.sql");
  const first = comments("db/migrations/0001_checker_ui.sql");

  it("1: a login in no role is not refused, it has no access", () => {
    for (const doc of [readme, adr, roles]) expect(doc).toMatch(/login in no role[^.]*not refused[^.]*permission denied/i);
    expect(adr).not.toMatch(/must be a member of `qr_web` and of no other role, or checker-ui refuses/);
    expect(roles).not.toMatch(/refuses to serve unless/);
    expect(comments(".env.example")).not.toMatch(/owns no table\): production refuses to serve checker-ui otherwise/);
  });

  it("2: a refusal is 503 for the API and the OG image, but /g/{token} is a 200 page", () => {
    for (const doc of [readme, adr]) expect(doc).toMatch(/API and the OG image answer 503[^.]*`\/g\/\{token\}`[^.]*200/);
    expect(adr).not.toMatch(/every checker-ui request answers 503|one `checker_ui_refused` line/);
    expect(readme).not.toMatch(/refuses to serve checker-ui requests \(503/);
  });

  it("3: schema_migrations is named as the exception wherever RLS or expires_at is claimed for every table", () => {
    for (const doc of [readme, adr, changelog]) expect(doc).toMatch(/every table except `schema_migrations`/i);
    for (const doc of [readme, adr, changelog, first]) expect(doc).not.toMatch(/every table has|on every table\. Policies/i);
    expect(first).toMatch(/RLS on every table in this file/);
  });

  it("4: the database owner is refused as schema_owner or as extra_membership, depending on who owns public", () => {
    const row = /^ *\| `schema_owner` \|[^\n]*$/m.exec(read("docs/adr/0003-checker-ui.md"))?.[0] ?? "";
    expect(row).toMatch(/database owner[^)]*`pg_database_owner` owns[^)]*`extra_membership`/);
  });

  it("5: a non-superuser migration owner needs CREATEROLE while the two roles do not exist", () => {
    for (const doc of [readme, adr, roles]) expect(doc).toMatch(/not a superuser needs CREATEROLE[^.]*do not exist/);
  });

  it("6: db:migrate does not remove a stray grant to qr_web", () => {
    for (const doc of [readme, adr, roles]) expect(doc).toMatch(/does not remove other grants to (these|the two) roles/);
    expect(changelog).not.toMatch(/`qr_web` has DELETE on no table/);
  });
});

describe("G-14: the documents describe migrate() and the role guard as they are now", () => {
  const oneLine = (t: string) => t.replace(/\s+/g, " ");
  const rawAdr = read("docs/adr/0003-checker-ui.md");
  const adr = oneLine(rawAdr);
  const readme = oneLine(read("README.md"));
  const changelog = oneLine(read("CHANGELOG.md"));

  it("README, ADR and CHANGELOG name every refusal reason of db:migrate and the new guard reason", () => {
    const code = read("apps/web/src/server/db/migrate.ts");
    const reasons = [...new Set([...code.matchAll(/new MigrationRefused\("([a-z_]+)"\)/g)].map((m) => m[1]!))];
    expect(reasons).toHaveLength(4);
    for (const doc of [readme, adr, changelog]) for (const reason of [...reasons, "database_create"]) expect(doc, reason).toContain(`\`${reason}\``);
  });

  it("the ADR guard table has every reason of the code, in the order of the code", () => {
    const code = read("apps/web/src/server/db/role-guard.ts");
    const inCode = [...code.matchAll(/safe: false, reason: "([a-z_]+)"/g)].map((m) => m[1]!);
    const table = rawAdr.slice(rawAdr.indexOf("| Reason | Refused when |"));
    const inAdr = table.slice(0, table.indexOf("\n\n")).split("\n").slice(2).flatMap((row) => [...row.split("|")[1]!.matchAll(/`([a-z_]+)`/g)].map((m) => m[1]!));
    expect(inAdr).toEqual(inCode);
    for (const reason of ["excess_privilege", "schema_create", "database_create"]) {
      expect(new RegExp(`^ *\\| \`${reason}\` \\|[^\\n]*$`, "m").exec(rawAdr)?.[0], reason).toContain("reachable `qr_web`");
    }
  });

  it("the limits are stated: schema public stays in the migration path, and other planted objects are not checked", () => {
    for (const doc of [readme, adr]) expect(doc).toMatch(/`public` stays in the `search_path`[^.]*not checked/);
  });

  /** The gate row inside the "### " section with this title. */
  const gate = (title: string, id: string) => {
    const section = rawAdr.split(/^### /m).find((part) => part.split("\n")[0]!.includes(title)) ?? "";
    return new RegExp(`^\\| ${id} \\|[^\\n]*$`, "m").exec(section)?.[0] ?? "";
  };

  it("G-14: every part is closed, each by its verdict", () => {
    const row = gate("Preconditions for the first public deployment", "G-14");
    expect(row).toContain("closed by `.reviews/checker-ui/g-14/verdict.md`");
    expect(row).toMatch(/g14-1[^|*]*is closed by `\.reviews\/checker-ui\/g-14\/verdict-pass2\.md`/);
    expect(row).toMatch(/p2b-1[^|*]*p2b-2[^|*]*are closed by `\.reviews\/checker-ui\/g-14\/verdict-pass3\.md`/);
    expect(row).toMatch(/p3-1[^|*]*p3-2[^|*]*p3-3[^|*]*are closed by `\.reviews\/checker-ui\/g-14\/verdict-pass4\.md`\. \*\*Closed\.\*\*/);
    expect(row).not.toMatch(/Open:|pending review/);
  });

  it("G-15 and the extended G-13 have the conditions of the verdict", () => {
    const g15 = gate("Preconditions for the first public deployment", "G-15");
    for (const needle of ["g14-5", "p3-6", "`pool.ts`", "ends the connection during a transaction", "web app or the maintenance worker first runs in production", "qualif", "`public`", "builder"]) expect(g15, needle).toContain(needle);
    const g13 = gate("Preconditions for migration 0002", "G-13");
    for (const needle of ["(f)", "g14-2", "(g)", "g14-3", "g14-6", "rename the schema"]) expect(g13, needle).toContain(needle);
  });

  it("SEC-checker-ui-g14-4: the owner rule is about the present owner, not about the first migration", () => {
    const rule = "`db:migrate` must run as the role that owns `public.schema_migrations`; any other role is refused, a superuser too.";
    for (const doc of [readme, adr, changelog]) expect(doc).not.toMatch(/migrated by the role that\s+migrated it first/);
    for (const doc of [adr, changelog]) expect(doc).toContain(rule);
  });

  /** The part of the README between two bold headings. */
  const part = (from: string, to: string) => {
    const at = readme.indexOf(from);
    expect(at, from).toBeGreaterThan(-1);
    return readme.slice(at, readme.indexOf(to, at));
  };
  const inOrder = (text: string, needles: string[]) => {
    const at = needles.map((n) => text.indexOf(n));
    expect(at, needles.join(" < ")).not.toContain(-1);
    expect(at).toEqual([...at].sort((a, b) => a - b));
  };

  it("SEC-checker-ui-p2b-1 / p2b-3 / p2b-4: a refused database is replaced, not repaired by hand", () => {
    const steps = part("**`db:migrate` is refused**", "**Changing the migration owner**");
    inOrder(steps, ["Only these causes of a refusal are harmless", "`role_switched`", "`schema_migrations_foreign_owner`", "In every other case, stop", "Do not repair the database by hand", "not even to look", "dropdb -i -h <host> -p <port> <name> && createdb -T template0 ", "Stop the web app", "**new** server", "Delete the old server"]);
    // The table has no other reason: these two never have a harmless cause.
    for (const reason of ["schema_migrations_not_a_table", "schema_migrations_trigger"]) expect(steps).not.toContain(`| \`${reason}\` |`);
    expect(steps).not.toContain("```sql");
    expect(readme).not.toMatch(/DROP TRIGGER|DROP TABLE|DROP VIEW|REASSIGN OWNED|\\dp|\\drds|\\d public|ALTER DATABASE [^`]* SET |SET ROLE NONE/);
    expect(adr).toMatch(/It is then replaced, not repaired by hand/);
    expect(changelog).toMatch(/replace the database, do not repair it by hand/);
  });

  it("SEC-checker-ui-p3-1 / p3-5: a replacement never copies template1, and the commands name their server", () => {
    // Every createdb and dropdb in the README, in case a second one is added.
    const commands = [...readme.matchAll(/(?:createdb|dropdb) [^&`]*/g)].map((m) => m[0]);
    expect(commands.length).toBeGreaterThanOrEqual(2);
    for (const c of commands) expect(c, c).toMatch(/-h <host> -p <port> <name>/);
    for (const c of commands) expect(c, c).toMatch(c.startsWith("createdb") ? /-T template0 -O <migration login>/ : /^dropdb -i /);
    expect(readme).toMatch(/If other applications use that server, delete only this database/);
    expect(adr).toMatch(/created from `template0`, because `template1` may hold planted objects/);
  });

  it("SEC-checker-ui-p3-2: a planted table gives `failed`, and that means replace the database too", () => {
    const steps = part("**`db:migrate` is refused**", "**Changing the migration owner**");
    inOrder(steps, ["**`db:migrate` fails**", "an object already exists", "treat it like a refusal that you did not cause", "In every other case, stop", "a failed run as described above", "Do not repair the database by hand"]);
    expect(adr).not.toContain("None is known to affect migration 0001");
    expect(adr).toMatch(/None is known to run during migration 0001, but one with the name of a new table or index makes it fail/);
    expect(changelog).toMatch(/`failed` run if the server log says that an object already exists/);
  });

  it("SEC-checker-ui-p3-3: the README undoes every form of the operator's own default role", () => {
    const row = /\| `role_switched` \|.*?Then run `db:migrate` again\. \|/.exec(readme)?.[0] ?? "";
    inOrder(row, ["You set a default role", "connected to **another** database", "`ALTER ROLE <migration login> RESET role;`", "`ALTER ROLE <migration login> IN DATABASE <name> RESET role;`", "`ALTER DATABASE <name> RESET role;`", "In `PGOPTIONS`: remove it"]);
  });

  it("SEC-checker-ui-p3-4: the owner change covers an owner of the database or of schema public", () => {
    const steps = part("**Changing the migration owner**", "`DATABASE_URL` is validated in every");
    inOrder(steps, ["only if you trust the owner of the database and the owner of schema `public`", "Run `db:migrate` as the present owner", "Run `db:migrate` as the new role", "with the first line of step 2", "`ALTER DATABASE <name> OWNER TO <new>;`", "`ALTER SCHEMA public OWNER TO <new>;`", "`REVOKE CREATE ON SCHEMA public FROM <old>;`"]);
  });

  it("SEC-checker-ui-p3-6: README and ADR name the case that is not logged as `failed`", () => {
    for (const doc of [readme, adr]) expect(doc).toMatch(/Database errors are logged only as `failed`\. One exception[^:]*: if the server ends the connection during the run[^.]*unhandled `error` event[^.]*\./);
  });

  it("SEC-checker-ui-p3-6: the documents do not promise that nothing is applied after a lost connection", () => {
    // Reproduced on 17.11: a connection ended during COMMIT left migration 0001 applied.
    for (const doc of [readme, adr]) expect(doc).toMatch(/unhandled `error` event[^|]{0,120}\. [^|]{0,40}[Nn]othing is applied[^.]*, unless the connection ends during the final COMMIT/);
    expect(readme).toMatch(/Run `db:migrate` again: it applies only what is missing\. If it stops like this again, continue as for "`db:migrate` fails"/);
  });

  it("SEC-checker-ui-p3-2 / p3-3: a failed run is explained first, and a right is granted only after the pin", () => {
    const steps = part("**`db:migrate` fails**", "Only these causes of a refusal are harmless");
    // Without the pin, Tab completion in psql ran a planted operator as the superuser (reproduced on 17.11).
    inOrder(steps, ["If that log shows nothing", "probably did not reach the server", "default role for the migration login yourself, undo it first", "A missing right you can grant", "psql", "paste `SET search_path = pg_catalog, pg_temp;` as the first line", "Tab key", "an object already exists"]);
    expect(readme).toMatch(/for all logins[^|]*\| [^|]*start `psql` with `PGOPTIONS='-c role=none'` and use `ALTER ROLE ALL RESET role;`/);
  });

  it("SEC-checker-ui-p4-1 to p4-4: the pin comes first in the table too; old login, timeout and a misleading `ok` are named", () => {
    const row = /\| `role_switched` \|.*?Then run `db:migrate` again\. \|/.exec(readme)?.[0] ?? "";
    inOrder(row, ["connected to **another** database", "first paste `SET search_path = pg_catalog, pg_temp;`", "`ALTER ROLE <migration login> RESET role;`", "`ALTER ROLE ALL RESET role;`, after the same first line"]);
    const owner = part("**Changing the migration owner**", "`DATABASE_URL` is validated in every");
    inOrder(owner, ["`REVOKE CREATE ON SCHEMA public FROM <old>;`", "can still give itself their rights", "`ALTER ROLE <old> NOLOGIN;`"]);
    const failed = part("**`db:migrate` fails**", "Only these causes of a refusal are harmless");
    inOrder(failed, ["A timeout usually means that another session", "run `db:migrate` again when it has ended", "shows an error that you cannot explain"]);
    const upgrade = part("**Database upgraded from PostgreSQL 14 or earlier:**", "**`db:migrate` is refused**");
    inOrder(upgrade, ["4. List the objects in `public`", "can still log `ok` (gate G-13)", "replace the database"]);
  });

  it("SEC-checker-ui-p4-2 / p4-4: NOLOGIN is followed by ending open sessions, and the one checked object is named", () => {
    // Reproduced on 17.11: a session opened before NOLOGIN still took qr_maintenance and deleted all rows.
    const owner = part("**Changing the migration owner**", "`DATABASE_URL` is validated in every");
    inOrder(owner, ["start `psql` again with the first line of step 2", "`ALTER ROLE <old> NOLOGIN;`", "does not end sessions that are already open", "`SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = '<old>';`"]);
    // migrate() does refuse a planted schema_migrations; it looks for no other planted object.
    expect(readme).toMatch(/Apart from `schema_migrations`, `db:migrate` does not look for them and can still log `ok` \(gate G-13\)/);
  });

  it("G-14: the plan does not call a closed pass pending", () => {
    const plan = oneLine(read("docs/plans/checker-ui.md"));
    const section = plan.slice(plan.indexOf("## Plan change requests (builder, gate G-14)"));
    expect(section).not.toMatch(/pending review/);
    for (const verdict of ["verdict.md", "verdict-pass2.md", "verdict-pass3.md", "verdict-pass4.md"]) {
      expect(section, verdict).toContain(`closed by \`.reviews/checker-ui/g-14/${verdict}\``);
    }
  });

  it("SEC-checker-ui-p2b-1: every psql command that the README tells a superuser to run comes after the search_path pin", () => {
    const upgrade = part("**Database upgraded from PostgreSQL 14 or earlier:**", "**`db:migrate` is refused**");
    inOrder(upgrade, ["SET search_path = pg_catalog, pg_temp;", "REVOKE CREATE ON SCHEMA public FROM PUBLIC;", "\\dn+ public", "do not drop it by hand"]);
    const code = part("**Changing the migration owner**", "`DATABASE_URL` is validated in every").split("```")[1]!;
    expect(code.replace(/^sql /, "").startsWith("SET search_path = pg_catalog, pg_temp;")).toBe(true);
    expect(code).not.toMatch(/SELECT|\\d/);
  });

  it("SEC-checker-ui-g14-4: the README says how to change the migration owner, for every table of every migration", () => {
    const steps = part("**Changing the migration owner**", "`DATABASE_URL` is validated in every");
    inOrder(steps, ["Run `db:migrate` as the present owner", "GRANT CREATE ON SCHEMA public TO <new>;", "OWNER TO <new>", "Run `db:migrate` as the new role"]);
    const dir = path.join(repoRoot, "db/migrations");
    const sql = fs.readdirSync(dir).map((f) => read(`db/migrations/${f}`)).join("\n");
    const tables = [...sql.matchAll(/^CREATE TABLE (?:IF NOT EXISTS )?(?:public\.)?(\w+)/gm)].map((m) => m[1]!);
    expect(tables).toEqual(expect.arrayContaining(["check_snapshots", "share_links", "report_requests"]));
    const moved = [...steps.matchAll(/ALTER TABLE public\.(\w+) OWNER TO <new>;/g)].map((m) => m[1]!);
    expect(moved.sort()).toEqual(["schema_migrations", ...tables].sort());
  });

  it("SEC-checker-ui-p2b-5: README, ADR and CHANGELOG say that a schema swap runs code as the migration owner", () => {
    for (const doc of [readme, adr, changelog]) expect(doc).toMatch(/swap[^.]*run code as the migration owner/);
  });

  it("SEC-checker-ui-g14-1: the app login must not own the database; ALTER ROLE ... SET role is refused", () => {
    for (const doc of [readme, adr]) expect(doc).toMatch(/app login must not own the database/);
    expect(adr).toMatch(/`ALTER ROLE \.\.\. SET role`[^.]*refused/);
  });

  it("SEC-checker-ui-g14-3 / g14-5 / g14-6: README, ADR and CHANGELOG name the limits that remain", () => {
    for (const [name, doc] of [["readme", readme], ["adr", adr], ["changelog", changelog]] as const) {
      expect(doc, name).toMatch(/INSERT or UPDATE on `schema_migrations`[^.]*not refused/);
      expect(doc, name).toMatch(/without `public`[^.]*G-15/);
      expect(doc, name).toMatch(/owner of schema `public`[^.]*swap[^.]*G-13/);
    }
  });

  it("only database errors are logged as a bare `failed`; an invalid DATABASE_URL is named", () => {
    for (const doc of [readme, adr]) expect(doc).not.toMatch(/(Every|All) other errors? (is|are) (still )?logged only as `failed`/);
  });

  it("the two code comments match the behaviour (JUDGE-checker-ui-p3-1, p3-2)", () => {
    const comment = (rel: string) => oneLine(read(rel).replace(/^\s*\* ?/gm, ""));
    expect(comment("apps/web/src/server/db/role-guard.ts")).toContain("the database owner where `pg_database_owner` owns the schema (default since PostgreSQL 15)");
    expect(comment("apps/web/src/server/checker-ui/deps.ts")).toMatch(/the API and the OG image answer 503, `\/g\/\{token\}` a 200/);
    expect(comment("apps/web/src/server/checker-ui/deps.ts")).not.toMatch(/every request answers 503|one log line/);
  });
});
