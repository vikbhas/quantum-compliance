import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { z } from "zod";
import { FindingSchema } from "./finding";
import { TlsErrorCodeSchema, TlsObservationSchema } from "./tls-check";
import { TLS_RULE_IDS, gradeTls } from "./tls-grade";

/**
 * Golden test (CLAUDE.md): every TLS rule has fixtures/<rule-id>/{positive,negative}/*.json
 * observations and a golden.json with the expected findings OF THAT RULE per file.
 * Negative files must produce [] for the rule; positive files must produce at least one finding.
 * Files named *.error.json hold a graded worker error instead of an observation
 * ({"error": "<code>"}, SEC-tls-checker-27) and are graded through the error path.
 */
const FIXTURES = path.resolve(__dirname, "../../../fixtures");
const GoldenFindingSchema = FindingSchema.omit({ id: true }).strict();
const ErrorFixtureSchema = z.object({ error: TlsErrorCodeSchema }).strict();

function gradeFixture(file: string, golden: Golden) {
  const base = { host: golden.host, now: new Date(golden.now) };
  const input = readJson(file);
  return file.endsWith(".error.json")
    ? gradeTls({ ...base, error: ErrorFixtureSchema.parse(input).error })
    : gradeTls({ ...base, observation: TlsObservationSchema.parse(input) });
}

interface Golden {
  ruleId: string;
  host: string;
  now: string;
  positive: Record<string, unknown[]>;
  negative: Record<string, unknown[]>;
}

function readJson(file: string): unknown {
  return JSON.parse(fs.readFileSync(file, "utf8"));
}

function listJson(dir: string): string[] {
  return fs
    .readdirSync(dir)
    .filter((f) => f.endsWith(".json"))
    .sort();
}

const ruleDirs = fs
  .readdirSync(FIXTURES)
  .filter((d) => d.startsWith("tls."))
  .sort();

describe("TLS rule fixtures", () => {
  it("one fixture folder per TLS rule, no extras", () => {
    expect(ruleDirs).toEqual([...TLS_RULE_IDS].sort());
  });

  describe.each(ruleDirs)("%s", (rule) => {
    const dir = path.join(FIXTURES, rule);
    const golden = readJson(path.join(dir, "golden.json")) as Golden;

    it("golden.json names the rule and has README.md", () => {
      expect(golden.ruleId).toBe(rule);
      expect(fs.existsSync(path.join(dir, "README.md"))).toBe(true);
    });

    for (const kind of ["positive", "negative"] as const) {
      it(`${kind}: golden lists exactly the files on disk (at least one)`, () => {
        const files = listJson(path.join(dir, kind));
        expect(files.length).toBeGreaterThan(0);
        expect(Object.keys(golden[kind]).sort()).toEqual(files);
      });

      it.each(listJson(path.join(dir, kind)))(`${kind}/%s matches golden`, (file) => {
        const { findings } = gradeFixture(path.join(dir, kind, file), golden);
        const actual = findings
          .filter((f) => f.ruleId === rule)
          .map((f) => {
            const rest: Partial<typeof f> = { ...f };
            delete rest.id;
            return rest;
          });
        const expected = (golden[kind][file] ?? []).map((f) => GoldenFindingSchema.parse(f));
        expect(actual).toEqual(expected);
        if (kind === "negative") expect(actual).toEqual([]);
        else expect(actual.length).toBeGreaterThan(0);
      });
    }
  });
});
