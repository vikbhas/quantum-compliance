import { ESLint } from "eslint";
import path from "node:path";
import { describe, expect, it } from "vitest";

// Regression tests for SEC-scaffold-2 and SEC-scaffold-r2-1: every way of reading the
// Node global outside env.ts is a lint error, and inline disable comments cannot hide it.
const repoRoot = path.resolve(__dirname, "../../../..");
const eslint = new ESLint({ cwd: repoRoot });

async function errorsFor(code: string, file = "apps/web/src/lib/__probe__.ts") {
  const [result] = await eslint.lintText(code, { filePath: path.join(repoRoot, file) });
  return (result?.messages ?? []).filter((m) => m.severity === 2).map((m) => m.ruleId);
}

async function problemsFor(code: string, file = "apps/web/src/lib/__probe__.ts") {
  const [result] = await eslint.lintText(code, { filePath: path.join(repoRoot, file) });
  return (result?.errorCount ?? 0) + (result?.warningCount ?? 0);
}

describe("SEC-scaffold-2: process.env lint ban", () => {
  it.each([
    ["direct", "export const a = process.env.SECRET;"],
    ["named import", 'import { env } from "node:process";\nexport const a = env;'],
    ["default import", 'import proc from "node:process";\nexport const a = proc;'],
    ["bare module", 'import { env } from "process";\nexport const a = env;'],
    ["globalThis", "export const a = globalThis.process;"],
    ["computed", 'export const a = process["env"];'],
    ["destructuring", "const { env } = process;\nexport const a = env;"],
  ])("flags %s access", async (_name, code) => {
    expect((await errorsFor(code)).length).toBeGreaterThan(0);
  });

  it("flags a new *.config.ts file (no glob exemption)", async () => {
    expect(await errorsFor("export const a = process.env.X;", "apps/web/src/foo.config.ts")).toContain(
      "no-restricted-properties",
    );
  });

  it("allows env.ts itself", async () => {
    expect(await errorsFor("export const a = process.env.X;", "apps/web/src/lib/env.ts")).toEqual([]);
  });
});

describe("SEC-scaffold-r2-1: extended process ban", () => {
  it.each([
    ["global.process", "export const a = global.process.env.X;"],
    ["globalThis computed", 'export const a = globalThis["process"].env.X;'],
    ["dynamic import node:process", 'export const a = await import("node:process");'],
    ["dynamic import process", 'export const a = await import("process");'],
    ["require process", 'export const a = require("node:process");'],
    ["node:module createRequire", 'import { createRequire } from "node:module";\nexport const r = createRequire;'],
    ["module createRequire", 'import { createRequire } from "module";\nexport const r = createRequire;'],
    ["aliasing", "const p = process;\nexport const a = p.env.X;"],
    ["non-null", "export const a = process!.env.X;"],
    ["optional chain", "export const a = process?.env?.X;"],
    ["bare global use", "export const a = process.cwd();"],
  ])("SEC-scaffold-r2-1: flags %s", async (_name, code) => {
    expect((await errorsFor(code)).length).toBeGreaterThan(0);
  });

  it.each([
    "// eslint-disable-next-line\nexport const a = process.env.X;",
    "/* eslint-disable */\nexport const a = process.env.X;",
    "export const a = process.env.X; // eslint-disable-line",
    "// eslint-disable-next-line no-restricted-properties, no-restricted-globals\nexport const a = process.env.X;",
  ])("SEC-scaffold-r2-1: inline disable comments cannot suppress the ban: %j", async (code) => {
    expect((await errorsFor(code)).length).toBeGreaterThan(0);
  });

  it("SEC-scaffold-r2-1: an inline disable comment is itself a lint problem", async () => {
    expect(await problemsFor("// eslint-disable-next-line no-console\nexport const a = 1;")).toBeGreaterThan(0);
  });

  it("SEC-scaffold-r2-1: runtime.ts may use signals/exit but still not the env", async () => {
    const file = "apps/web/src/lib/runtime.ts";
    expect(await errorsFor('export const on = (cb: () => void) => process.once("SIGTERM", cb);', file)).toEqual([]);
    expect((await errorsFor("export const a = process.env.X;", file)).length).toBeGreaterThan(0);
  });
});

// JUDGE-tls-checker-1: reviewer PoCs under .reviews/ are evidence, not product code, and
// must not break `npm run lint`; product code must still be linted.
describe("JUDGE-tls-checker-1: lint scope", () => {
  it("ignores .reviews/** and still lints apps/web/src", async () => {
    expect(await eslint.isPathIgnored(path.join(repoRoot, ".reviews/tls-checker/round-1/red-team-poc/live/live-poc.mjs"))).toBe(true);
    expect(await eslint.isPathIgnored(path.join(repoRoot, ".reviews/any/round-9/x.ts"))).toBe(true);
    expect(await eslint.isPathIgnored(path.join(repoRoot, "apps/web/src/lib/env.ts"))).toBe(false);
  });
});
