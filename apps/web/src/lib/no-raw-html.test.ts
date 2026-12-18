import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";

/**
 * checker-ui plan §2/T2/T6: lint-independent greps over the web app source.
 * - No component may render raw HTML.
 * - No redirect-style parameter is read anywhere (no open redirect / link poisoning).
 */
const SRC = path.resolve(__dirname, "..");
const SELF = path.relative(SRC, __filename);

function files(dir: string, out: string[] = []): string[] {
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, e.name);
    if (e.isDirectory()) files(full, out);
    else if (/\.(tsx?|mts|cts|jsx?)$/.test(e.name)) out.push(full);
  }
  return out;
}

const sources = files(SRC).filter((f) => path.relative(SRC, f) !== SELF);

describe("T2: no raw HTML", () => {
  it("scans the app, components and server code", () => {
    expect(sources.length).toBeGreaterThan(40);
    expect(sources.some((f) => f.endsWith("check-result.tsx"))).toBe(true);
  });

  it("no source file uses dangerouslySetInnerHTML, innerHTML or outerHTML", () => {
    const hits = sources.filter((f) => /dangerouslySetInnerHTML|\.innerHTML\b|\.outerHTML\b|insertAdjacentHTML/.test(fs.readFileSync(f, "utf8")));
    expect(hits).toEqual([]);
  });
});

describe("T6: no redirect parameters", () => {
  it("no source reads a next/redirect/returnTo/url/continue parameter", () => {
    const re = /(searchParams|params|query)\??\.(get\(\s*)?["'`]?(next|redirect|redirectTo|returnTo|return_to|continue|url)["'`]?/;
    const hits = sources.filter((f) => re.test(fs.readFileSync(f, "utf8")));
    expect(hits).toEqual([]);
  });

  it("the only client-side navigation is the UUID-guarded push to /check/{uuid}", () => {
    const pushes = sources.flatMap((f) =>
      [...fs.readFileSync(f, "utf8").matchAll(/router\.(push|replace)\(([^)]*)\)/g)].map((m) => `${path.basename(f)}: ${m[2]}`),
    );
    expect(pushes).toEqual(["check-form.tsx: `/check/${body.checkId}`"]);
  });
});
