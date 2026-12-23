import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";

const src = path.resolve(__dirname, "../..");
const files = fs.readdirSync(src, { recursive: true, encoding: "utf8" }).filter((f) => f.endsWith(".int.test.ts"));

/**
 * The CREATE and DROP statements for roles in a source text, except those for a variable whose last declaration before the statement
 * has a random part: a constant built with randomBytes(), or a loop over a list that starts empty and is filled only with such constants.
 */
function sharedRoleStatements(text: string): string[] {
  const random = (name: string, at: number): boolean => {
    const declared = [...text.slice(0, at).matchAll(new RegExp(`\\b(?:const|let|var) ${name}\\b(?:[^=;]*= ([^;]*);| of ([^)]*))`, "g"))].at(-1);
    if (!declared) return false;
    const [, value, list] = declared;
    const all = (uses: RegExpExecArray[], from?: number) => uses.length > 0 && uses.every((u) => random(u[1]!, from ?? u.index));
    if (value !== undefined) return /randomBytes\(/.test(value) || (value.startsWith("`") && all([...value.matchAll(/\$\{(\w+)\}/g)], declared.index));
    const array = /^(\w+)(?:\.reverse\(|$)/.exec(list!)?.[1];
    return array !== undefined && text.includes(`const ${array}: string[] = [];`) && all([...text.matchAll(new RegExp(`\\b${array}\\.push\\((\\w+)\\)`, "g"))]);
  };
  return [...text.matchAll(/\b(?:CREATE|DROP)\s+(?:ROLE|USER|GROUP)\s+(?:IF\s+EXISTS\s+)?(?:\$\{(\w+)\}|\S+)/gi)].filter((m) => !(m[1] && random(m[1], m.index))).map((m) => m[0]);
}

/** Roles belong to the whole server, and the integration test files run in parallel: only int-global-setup.ts may create or drop shared ones. */
describe("SEC-checker-ui-p6-6: no integration test file creates or drops `anon`, `authenticated` or another shared role", () => {
  it("in every *.int.test.ts", () => {
    expect(files.length).toBeGreaterThanOrEqual(10);
    for (const f of files) expect(sharedRoleStatements(fs.readFileSync(path.join(src, f), "utf8")), f).toEqual([]);
  });

  it("the check finds a name in the text, in a loop, in a constant and in a list", () => {
    for (const bad of [
      "q(`CREATE ROLE anon NOLOGIN`)",
      "q('drop role if exists authenticated')",
      'for (const role of ["anon", "authenticated"]) q(`CREATE ROLE ${role} NOLOGIN`);',
      'const created: string[] = []; for (const role of ["anon"]) created.push(role); for (const role of created) q(`DROP ROLE ${role}`);',
      'const r = "anon"; q(`CREATE ROLE ${r}`);',
      'const r = `qr_${randomBytes(4).toString("hex")}`; for (const r of ["anon"]) q(`DROP ROLE ${r}`);',
      "const f = (role: string) => q(`CREATE USER ${role}`);",
    ]) expect(sharedRoleStatements(bad), bad).not.toEqual([]);
    expect(sharedRoleStatements('const a = `x_${randomBytes(4).toString("hex")}`; const b = `${a}_m`; q(`CREATE ROLE ${b} LOGIN`); q(`DROP ROLE IF EXISTS ${a}`);')).toEqual([]);
  });
});

/** That is why vitest.config.ts may leave them out of the unit coverage: `npm run test:int` runs them, and no product file does. */
it("no product file imports int-global-setup.ts, migrate-run.ts or worker-run.ts", () => {
  const importsHelper = (text: string) => /["'`][^"'`]*\/(int-global-setup|migrate-run|worker-run)(\.[cm]?[jt]sx?)?["'`]/.test(text);
  const others = fs.readdirSync(src, { recursive: true, encoding: "utf8" }).filter((f) => /\.tsx?$/.test(f) && !/\.test\.tsx?$/.test(f));
  expect(others.length).toBeGreaterThan(50);
  expect(others.filter((f) => importsHelper(fs.readFileSync(path.join(src, f), "utf8")))).toEqual([]);
  expect(importsHelper(fs.readFileSync(path.join(src, "server/db/migrate-main.int.test.ts"), "utf8"))).toBe(true);
  // SEC-checker-ui-p8-7
  for (const text of ['from "./worker-run.js"', 'from "../worker-run.ts"', "import(`../db/migrate-run`)"]) expect(importsHelper(text), text).toBe(true);
});
