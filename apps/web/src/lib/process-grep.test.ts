import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";

/**
 * SEC-scaffold-r2-1: lint-independent check. ESLint can be misconfigured or skipped; this
 * test greps the source itself, so no comment or config can suppress it. The Node global
 * may only be named in the files below. Comments are stripped first; strings are not.
 */
const repoRoot = path.resolve(__dirname, "../../../..");
const ALLOWED = new Set([
  "apps/web/src/lib/env.ts", // the one place env is read and validated
  "apps/web/src/lib/runtime.ts", // signals and exit for the consumer; must not read env (checked below)
  "apps/web/next.config.ts",
  "apps/web/playwright.config.ts",
  // Tests that contain the word as lint probes / in this check itself.
  "apps/web/src/lib/eslint-env-ban.test.ts",
  "apps/web/src/lib/process-grep.test.ts",
]);
const ROOTS = ["apps/web/src", "apps/web/e2e", "packages/shared/src"];
const ROOT_FILES = ["apps/web/next.config.ts", "apps/web/playwright.config.ts", "apps/web/vitest.config.ts", "packages/shared/vitest.config.ts"];

function walk(dir: string, out: string[]) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) walk(full, out);
    else if (/\.(ts|tsx|mts|cts|js|mjs|cjs)$/.test(entry.name)) out.push(full);
  }
}

function stripComments(src: string): string {
  return src.replace(/\/\*[\s\S]*?\*\//g, "").replace(/(^|[^:"'`])\/\/.*$/gm, "$1");
}

function sourceFiles(): string[] {
  const files: string[] = [];
  for (const r of ROOTS) walk(path.join(repoRoot, r), files);
  for (const f of ROOT_FILES) files.push(path.join(repoRoot, f));
  return files.map((f) => path.relative(repoRoot, f).split(path.sep).join("/"));
}

describe("SEC-scaffold-r2-1: grep for the Node global outside the allowlist", () => {
  it("scans a non-trivial set of files", () => {
    expect(sourceFiles().length).toBeGreaterThan(20);
  });

  it("no source file outside the allowlist names it", () => {
    const offenders = sourceFiles().filter((rel) => {
      if (ALLOWED.has(rel)) return false;
      return /\bprocess\b/.test(stripComments(fs.readFileSync(path.join(repoRoot, rel), "utf8")));
    });
    expect(offenders).toEqual([]);
  });

  it("runtime.ts never touches the environment", () => {
    const src = stripComments(fs.readFileSync(path.join(repoRoot, "apps/web/src/lib/runtime.ts"), "utf8"));
    expect(src).not.toMatch(/\benv\b|\bargv\b|\["/);
  });

  it("stripComments keeps code and drops comments", () => {
    expect(stripComments("a // process\nb /* process */ c")).not.toMatch(/process/);
    expect(stripComments('const u = "http://x"; process')).toMatch(/process/);
  });
});
