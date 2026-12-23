import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import type { Queryable } from "../db/pool";
import { RETENTION_SWEEP_EVERY_MS, SWEEP_STATEMENTS, sweep } from "./sweep";

function fakeDb(counts: Record<string, number> = {}) {
  const calls: { text: string; params: readonly unknown[] | undefined }[] = [];
  const db: Queryable = {
    async query<R>(text: string, params?: readonly unknown[]) {
      calls.push({ text, params });
      const table = /DELETE FROM public\.(\w+)/.exec(text)?.[1] ?? "";
      return { rows: [] as R[], rowCount: counts[table] ?? 0 };
    },
  };
  return { db, calls };
}

describe("retention sweep (plan §3)", () => {
  it("deletes expired rows from every table that has expires_at, parameterised, children first", async () => {
    const now = new Date("2026-12-14T12:00:00Z");
    const { db, calls } = fakeDb({ share_links: 2, report_requests: 1 });
    const out = await sweep(db, now);
    expect(out).toEqual({ share_links: 2, report_requests: 1, check_snapshots: 0 });
    expect(calls.map((c) => /DELETE FROM public\.(\w+)/.exec(c.text)?.[1])).toEqual(["share_links", "report_requests", "check_snapshots"]);
    for (const c of calls) {
      expect(c.text).toMatch(/WHERE expires_at OPERATOR\(pg_catalog\.<\) \$1$/);
      expect(c.params).toEqual([now]);
    }
  });

  it("covers exactly the tables the migrations create (except schema_migrations)", () => {
    const dir = path.resolve(__dirname, "../../../../../db/migrations");
    const created = new Set<string>();
    for (const f of fs.readdirSync(dir)) {
      for (const m of fs.readFileSync(path.join(dir, f), "utf8").matchAll(/CREATE TABLE\s+([a-z_]+)/g)) created.add(m[1]!);
    }
    expect(new Set(Object.keys(SWEEP_STATEMENTS))).toEqual(created);
  });

  it("runs every 15 minutes", () => {
    expect(RETENTION_SWEEP_EVERY_MS).toBe(15 * 60 * 1000);
  });
});
