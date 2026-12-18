import { defineConfig, globalIgnores } from "eslint/config";
import nextVitals from "eslint-config-next/core-web-vitals";
import nextTs from "eslint-config-next/typescript";

const ENV_MSG = "Use the validated env from apps/web/src/lib/env.ts.";

export default defineConfig([
  // SEC-scaffold-r2-1: inline "eslint-disable" comments are ignored (and reported), so no
  // comment can switch off the env ban or any other rule.
  { linterOptions: { noInlineConfig: true, reportUnusedDisableDirectives: "error" } },
  globalIgnores([
    "**/node_modules/**",
    "**/.next/**",
    "**/coverage/**",
    "**/coverage-int/**",
    "**/playwright-report/**",
    "**/test-results/**",
    "**/next-env.d.ts",
    "fixtures/**",
    "workers/**",
    // JUDGE-tls-checker-1: reviewer evidence (PoCs, adversarial tests); never product code.
    ".reviews/**",
  ]),
  ...nextVitals,
  ...nextTs,
  {
    settings: { next: { rootDir: "apps/web/" } },
    rules: {
      "no-eval": "error",
      "no-implied-eval": "error",
      "no-new-func": "error",
      "@typescript-eslint/no-explicit-any": "error",
      "@typescript-eslint/consistent-type-imports": "error",
      // Read env only via apps/web/src/lib/env.ts (validated with zod). Covers the
      // direct, aliased, globalThis and computed-access forms (SEC-scaffold-2).
      "no-restricted-properties": [
        "error",
        { object: "process", property: "env", message: ENV_MSG },
      ],
      // SEC-scaffold-r2-1: the globals themselves, so aliasing, `process!`, `process?.`,
      // `global.process` and any other spelling are caught at the identifier.
      "no-restricted-globals": [
        "error",
        { name: "process", message: ENV_MSG },
        { name: "global", message: ENV_MSG },
      ],
      "no-restricted-imports": [
        "error",
        {
          paths: [
            { name: "process", message: ENV_MSG },
            { name: "node:process", message: ENV_MSG },
            { name: "module", message: ENV_MSG },
            { name: "node:module", message: ENV_MSG },
          ],
        },
      ],
      "no-restricted-syntax": [
        "error",
        { selector: "MemberExpression[object.name='globalThis'][property.name='process']", message: ENV_MSG },
        { selector: "MemberExpression[object.name='globalThis'][computed=true]", message: ENV_MSG },
        { selector: "MemberExpression[object.name='process'][computed=true]", message: ENV_MSG },
        { selector: "VariableDeclarator[init.name='process'] > ObjectPattern", message: ENV_MSG },
        { selector: "ImportExpression[source.value=/^(node:)?(process|module)$/]", message: ENV_MSG },
        { selector: "CallExpression[callee.name='require'][arguments.0.value=/^(node:)?(process|module)$/]", message: ENV_MSG },
      ],
    },
  },
  {
    // Config files and the env module itself are allowed to read process.env.
    // Explicit list, not a glob, so new "*.config.ts" files cannot opt out (SEC-scaffold-2).
    files: ["apps/web/next.config.ts", "apps/web/playwright.config.ts", "apps/web/src/lib/env.ts"],
    rules: { "no-restricted-properties": "off", "no-restricted-globals": "off" },
  },
  {
    // Signals and exit code only; env access stays banned here (SEC-scaffold-r2-1).
    files: ["apps/web/src/lib/runtime.ts"],
    rules: { "no-restricted-globals": "off" },
  },
]);
