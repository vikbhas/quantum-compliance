import fs from "node:fs";
import path from "node:path";
import { createHash, randomUUID } from "node:crypto";
import { expect } from "@playwright/test";
import { Redis } from "ioredis";
import pg from "pg";
import { E2E_DATABASE_URL, E2E_OUTBOX_DIR, E2E_REDIS_URL } from "./constants";

/** A random client IP per test, sent through the one trusted proxy hop, so rate limits do not interfere. */
export function clientIp(): string {
  const b = () => Math.floor(Math.random() * 250) + 1;
  return `100.${b()}.${b()}.${b()}`;
}

/** A unique recipient on the reserved e2e domain (never a real mailbox). */
export function e2eEmail(tag: string): string {
  return `${tag}-${randomUUID().slice(0, 8)}@e2e-fixture.eu`;
}

const FIXTURES = path.resolve(__dirname, "../test-fixtures/checker-ui");

/**
 * Seeds a finished check result directly into the e2e Redis (the key the tls-check API reads),
 * so these specs never enqueue jobs (tls-check.spec.ts asserts on the queue).
 */
export async function seedResult(fixture: string, overrides: Record<string, unknown> = {}): Promise<string> {
  const checkId = randomUUID();
  const result = { ...JSON.parse(fs.readFileSync(path.join(FIXTURES, fixture), "utf8")), scanId: checkId, ...overrides };
  const redis = new Redis(E2E_REDIS_URL, { maxRetriesPerRequest: 1 });
  try {
    await redis.set(`tlscheck:result:${checkId}`, JSON.stringify(result), "EX", 3600);
  } finally {
    redis.disconnect();
  }
  return checkId;
}

export interface OutboxMail {
  to: string;
  subject: string;
  text: string;
  locale: string;
}

/** Every email in the outbox addressed to `to`. */
export function outboxFor(to: string): OutboxMail[] {
  if (!fs.existsSync(E2E_OUTBOX_DIR)) return [];
  return fs
    .readdirSync(E2E_OUTBOX_DIR)
    .map((f) => JSON.parse(fs.readFileSync(path.join(E2E_OUTBOX_DIR, f), "utf8")) as OutboxMail)
    .filter((m) => m.to === to);
}

/** Raw text of every outbox file (for "nothing was written" assertions). */
export function outboxRaw(): string {
  if (!fs.existsSync(E2E_OUTBOX_DIR)) return "";
  return fs
    .readdirSync(E2E_OUTBOX_DIR)
    .map((f) => fs.readFileSync(path.join(E2E_OUTBOX_DIR, f), "utf8"))
    .join("\n");
}

/** Waits for the confirm link in the (single) email to `to`. */
export async function confirmLinkFor(to: string): Promise<string> {
  await expect.poll(() => outboxFor(to).length, { timeout: 10_000 }).toBeGreaterThan(0);
  const m = /(http:\/\/127\.0\.0\.1:\d+\/report\/confirm#t=[A-Za-z0-9_-]{43})/.exec(outboxFor(to)[0]!.text);
  expect(m, "confirm link in the email").not.toBeNull();
  return m![1]!;
}

export async function sql<R extends Record<string, unknown>>(text: string, params: unknown[] = []): Promise<R[]> {
  const client = new pg.Client({ connectionString: E2E_DATABASE_URL });
  await client.connect();
  try {
    return (await client.query(text, params)).rows as R[];
  } finally {
    await client.end();
  }
}

/** The report_requests row of a confirm token (rows hold only SHA-256(token), never the address). */
export async function requestRow(token: string): Promise<{ status: string; downloads: number; recipient_key: string } | undefined> {
  const hash = createHash("sha256").update(token).digest();
  const rows = await sql<{ status: string; downloads: number; recipient_key: string }>(
    "SELECT status, downloads, recipient_key FROM report_requests WHERE confirm_token_hash = $1",
    [hash],
  );
  return rows[0];
}

/** Text of every row of every checker-ui table (for "the address is stored nowhere" assertions). */
export async function dumpAllTables(): Promise<string> {
  const parts: string[] = [];
  for (const q of [
    "SELECT coalesce(string_agg(t::text, ' '), '') AS d FROM report_requests t",
    "SELECT coalesce(string_agg(t::text, ' '), '') AS d FROM share_links t",
    "SELECT coalesce(string_agg(t::text, ' '), '') AS d FROM check_snapshots t",
    "SELECT coalesce(string_agg(t::text, ' '), '') AS d FROM schema_migrations t",
  ]) {
    parts.push((await sql<{ d: string }>(q))[0]?.d ?? "");
  }
  const tables = await sql<{ n: number }>("SELECT count(*)::int AS n FROM information_schema.tables WHERE table_schema = 'public'");
  expect(tables[0]?.n, "dumpAllTables covers every public table").toBe(4);
  return parts.join("\n");
}
