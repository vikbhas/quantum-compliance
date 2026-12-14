import { ESLint } from "eslint";
import path from "node:path";
import { describe, expect, it } from "vitest";

// Regression tests for SEC-scaffold-2: every way of reading process.env outside env.ts is a lint error.
const repoRoot = path.resolve(__dirname, "../../../..");
const eslint = new ESLint({ cwd: repoRoot });

async function errorsFor(code: string, file = "apps/web/src/lib/__probe__.ts") {
  const [result] = await eslint.lintText(code, { filePath: path.join(repoRoot, file) });
  return (result?.messages ?? []).filter((m) => m.severity === 2).map((m) => m.ruleId);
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
