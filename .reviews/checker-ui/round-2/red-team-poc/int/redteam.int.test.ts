/**
 * Red-team PoC, checker-ui round 2, integration level: real Postgres 17 (loopback, superuser via trust
 * auth) and real Redis 7 (loopback, DB 12). NOT part of the application suite; imports app code read-only.
 * Run: ./run-int-poc.sh   (creates and drops database qr_rt2_int and roles rt2_*; flushes Redis DB 12)
 * Convention: each test asserts the SECURE behaviour; a FAILING test = the attack worked.
 */
import path from "node:path";
import { CONSENT_TEXT_VERSION } from "@quantumready/shared";
import { Redis } from "ioredis";
import pg from "pg";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { checkSessionRole } from "@/server/db/role-guard";
import { migrate } from "@/server/db/migrate";
import { createDb, type Db } from "@/server/db/pool";
import { MemoryMailer } from "@/server/mail/memory";
import { renderTlsReportPdf } from "@/server/report-pdf/render";
import { TlsCheckStore, redisKv } from "@/server/tls-check/store";
import { handleConfirm, handleReportRequest, type CheckerUiDeps } from "@/server/checker-ui/handlers";
import { CheckerUiLimiter, ledgerKeys } from "@/server/checker-ui/rate-limit";
import { GLOBAL_EMAILS_PER_DAY, P_RCPT, redisSendLedger } from "@/server/checker-ui/recipient-ledger";
import { PgReportRequestStore } from "@/server/checker-ui/report-request";
import { PgShareStore } from "@/server/checker-ui/share";
import { PgSnapshotStore } from "@/server/checker-ui/snapshot-store";
import { loadFixture } from "@/server/checker-ui/store-contract";
import { newConfirmToken, newShareToken } from "@/server/checker-ui/tokens";

const ROOT = path.resolve(process.cwd(), "../..");
const DB = "qr_rt2_int";
const ADMIN = "postgres://127.0.0.1:5432/postgres";
const OWNER_URL = `postgres://127.0.0.1:5432/${DB}`;
const REDIS_URL = "redis://127.0.0.1:6379/12";
const ROLES = ["rt2_app_writeall", "rt2_app_noinherit", "rt2_app_maint", "rt2_owner_login", "rt2_owner"];
const ORIGIN = "https://quantumready.example.eu";
const CHECK = "0b8f4f3e-1c2d-4e5f-9a0b-0000000000b2";

async function adminSql(text: string, url = ADMIN) {
  const c = new pg.Client({ connectionString: url });
  await c.connect();
  try {
    return await c.query(text);
  } finally {
    await c.end();
  }
}

async function asRole(role: string, fn: (c: pg.Client) => Promise<void>) {
  const c = new pg.Client({ connectionString: `postgres://${role}@127.0.0.1:5432/${DB}` });
  await c.connect();
  try {
    await fn(c);
  } finally {
    await c.end();
  }
}

let owner: Db;
let redis: Redis;

async function dropRoles() {
  for (const r of ROLES) {
    const exists = await adminSql(`SELECT 1 FROM pg_roles WHERE rolname = '${r}'`);
    if (exists.rowCount) {
      await adminSql(`DROP OWNED BY ${r} CASCADE`, OWNER_URL).catch(() => undefined);
      await adminSql(`DROP ROLE ${r}`);
    }
  }
}

beforeAll(async () => {
  await adminSql(`DROP DATABASE IF EXISTS ${DB} WITH (FORCE)`);
  await dropRoles();
  await adminSql(`CREATE DATABASE ${DB}`);
  owner = createDb(OWNER_URL, { max: 4 });
  await migrate(owner, { migrationsDir: path.join(ROOT, "db/migrations"), rolesFile: path.join(ROOT, "db/roles.sql") });
  // A dedicated non-superuser owner role (like a Supabase migration role), so the guard's owner check is meaningful.
  await owner.query("CREATE ROLE rt2_owner NOLOGIN NOSUPERUSER NOBYPASSRLS");
  for (const t of ["check_snapshots", "share_links", "report_requests", "schema_migrations"]) await owner.query(`ALTER TABLE ${t} OWNER TO rt2_owner`);
  redis = new Redis(REDIS_URL, { maxRetriesPerRequest: 1 });
  await redis.flushdb();
}, 60_000);

afterAll(async () => {
  await redis?.flushdb();
  redis?.disconnect();
  await owner?.end();
  await adminSql(`DROP DATABASE IF EXISTS ${DB} WITH (FORCE)`);
  await dropRoles();
});

async function seedRows() {
  const snap = await owner.query<{ id: string }>(
    `INSERT INTO check_snapshots (check_id, host, result, created_at, expires_at)
     VALUES (gen_random_uuid(), 'a.corp-fixture.eu', '{}'::jsonb, now(), now() + interval '30 days') RETURNING id`,
  );
  await owner.query(
    `INSERT INTO report_requests (snapshot_id, recipient_key, locale, consent_text_version, confirm_token_hash, status, created_at, expires_at)
     VALUES ($1, repeat('a', 64), 'en', '2026-12-v2', decode(repeat('ab', 32), 'hex'), 'pending', now(), now() + interval '2 days')`,
    [snap.rows[0]!.id],
  );
}

const guardFor = async (role: string) => {
  const db = createDb(`postgres://${role}@127.0.0.1:5432/${DB}`, { max: 1 });
  try {
    return await checkSessionRole(db);
  } finally {
    await db.end();
  }
};

describe("RT2-8 role guard (L-5) bypass: guard passes but the role is not least-privilege", () => {
  it("control: a login that inherits the owner role is refused", async () => {
    await adminSql("CREATE ROLE rt2_owner_login LOGIN NOSUPERUSER NOBYPASSRLS");
    await adminSql("GRANT rt2_owner TO rt2_owner_login");
    expect(await guardFor("rt2_owner_login")).toEqual({ safe: false, reason: "table_owner" });
  });

  it("qr_web member + pg_write_all_data: guard says safe, yet the role DELETEs every report_requests row", async () => {
    await adminSql("CREATE ROLE rt2_app_writeall LOGIN NOSUPERUSER NOBYPASSRLS");
    await adminSql("GRANT qr_web TO rt2_app_writeall");
    await adminSql("GRANT pg_write_all_data TO rt2_app_writeall");
    await seedRows();
    const verdict = await guardFor("rt2_app_writeall");
    let deleted = 0;
    await asRole("rt2_app_writeall", async (c) => {
      deleted = (await c.query("DELETE FROM report_requests")).rowCount ?? 0;
    });
    // Secure: either the guard refuses this role, or the role cannot delete (qr_web has DELETE on no table).
    expect({ verdict, deleted }).toEqual({ verdict: { safe: true }, deleted: 1 }); // observed today
    expect(verdict.safe && deleted > 0, "guard accepted a role that can DELETE checker-ui rows").toBe(false);
  });

  it("qr_web member + qr_maintenance member: guard says safe, yet the web role can DELETE (sweep privilege)", async () => {
    await adminSql("CREATE ROLE rt2_app_maint LOGIN NOSUPERUSER NOBYPASSRLS");
    await adminSql("GRANT qr_web, qr_maintenance TO rt2_app_maint");
    await seedRows();
    const verdict = await guardFor("rt2_app_maint");
    let deleted = 0;
    await asRole("rt2_app_maint", async (c) => {
      deleted = (await c.query("DELETE FROM report_requests")).rowCount ?? 0;
    });
    expect(verdict.safe && deleted > 0, "guard accepted a role that can DELETE checker-ui rows").toBe(false);
  });

  it("qr_web member + NOINHERIT membership in the owner role: guard says safe, yet SET ROLE gives owner rights (RLS off, DDL)", async () => {
    await adminSql("CREATE ROLE rt2_app_noinherit LOGIN NOSUPERUSER NOBYPASSRLS");
    await adminSql("GRANT qr_web TO rt2_app_noinherit");
    await adminSql("GRANT rt2_owner TO rt2_app_noinherit WITH INHERIT FALSE");
    const verdict = await guardFor("rt2_app_noinherit");
    let becameOwner = false;
    await asRole("rt2_app_noinherit", async (c) => {
      await c.query("SET ROLE rt2_owner");
      await c.query("ALTER TABLE report_requests DISABLE ROW LEVEL SECURITY");
      await c.query("ALTER TABLE report_requests ENABLE ROW LEVEL SECURITY"); // restore
      becameOwner = true;
    });
    expect({ verdict, becameOwner }).toEqual({ verdict: { safe: true }, becameOwner: true }); // observed today
    expect(verdict.safe && becameOwner, "guard accepted a role that can SET ROLE to the table owner").toBe(false);
  });
});

describe("RT2-9 P-RCPT ledger races on real Redis", () => {
  const ledger = () => redisSendLedger(redis);
  it("50 concurrent reserves for one recipient: at most 2 succeed", async () => {
    await redis.flushdb();
    const keys = ledgerKeys("f".repeat(64), new Date());
    const out = await Promise.all(Array.from({ length: 50 }, (_, i) => ledger().reserve(keys, `m${i}`, Date.now())));
    expect(out.filter((o) => o === "reserved").length).toBe(P_RCPT.unconfirmedCap);
  });
  it("concurrent reserves of 50 distinct recipients at global 297: at most 3 succeed", async () => {
    await redis.flushdb();
    const now = new Date();
    await redis.set(ledgerKeys("x", now).global, String(GLOBAL_EMAILS_PER_DAY - 3));
    const out = await Promise.all(Array.from({ length: 50 }, (_, i) => ledger().reserve(ledgerKeys(i.toString(16).padStart(64, "0"), now), `m${i}`, now.getTime())));
    expect(out.filter((o) => o === "reserved").length).toBe(3);
    expect(Number(await redis.get(ledgerKeys("x", now).global))).toBe(GLOBAL_EMAILS_PER_DAY);
  });
  it("double release of one reservation decrements the global count once", async () => {
    await redis.flushdb();
    const now = new Date();
    const keys = ledgerKeys("e".repeat(64), now);
    await ledger().reserve(keys, "m1", now.getTime());
    await ledger().reserve(ledgerKeys("d".repeat(64), now), "m2", now.getTime());
    await Promise.all([ledger().release(keys, "m1"), ledger().release(keys, "m1"), ledger().release(keys, "m1")]);
    expect(Number(await redis.get(keys.global))).toBe(1);
  });
  it("confirm racing a concurrent reserve for the same mailbox never exceeds 6 sends total", async () => {
    await redis.flushdb();
    const now = Date.now();
    const keys = ledgerKeys("c".repeat(64), new Date(now));
    let sent = 0;
    for (let round = 0; round < 10; round++) {
      const res = await Promise.all(Array.from({ length: 5 }, (_, i) => ledger().reserve(keys, `r${round}-${i}`, now + round)));
      for (const [i, o] of res.entries()) {
        if (o === "reserved") {
          sent++;
          await ledger().confirmed(keys.unconfirmed, `r${round}-${i}`); // the owner confirms everything at once
        }
      }
    }
    expect(sent).toBe(P_RCPT.totalCap);
  });
});

describe("RT2-10 end-to-end race on the real stack (pg stores as owner, Redis ledger)", () => {
  it("20 parallel requests for one mailbox (+tag variants, 20 clients) send at most 2 emails", async () => {
    await redis.flushdb();
    const kv = redisKv(redis);
    const results = new TlsCheckStore(kv);
    await results.saveResult(loadFixture("grade-a.json", { scanId: CHECK }));
    const mail = new MemoryMailer({ appOrigin: ORIGIN, from: "noreply@quantumready.example.eu" });
    const deps: CheckerUiDeps = {
      results,
      snapshots: new PgSnapshotStore(owner),
      shares: new PgShareStore(owner),
      reports: new PgReportRequestStore(owner),
      limiter: new CheckerUiLimiter(kv, redisSendLedger(redis)),
      mailer: mail,
      hmacKey: "h".repeat(64),
      emailHmacKey: "e".repeat(64),
      trustedProxyHops: 1,
      appOrigin: ORIGIN,
      now: () => new Date(),
      newShareToken,
      newConfirmToken,
      renderPdf: renderTlsReportPdf,
      log: () => {},
    };
    const reqs = Array.from({ length: 20 }, (_, i) =>
      handleReportRequest(
        new Request(`${ORIGIN}/api/v1/report-requests`, {
          method: "POST",
          headers: { origin: ORIGIN, "content-type": "application/json", "x-forwarded-for": `203.0.113.${i + 1}` },
          body: JSON.stringify({ checkId: CHECK, email: `Victim+${i}@Corp-Fixture.eu`, locale: "en", consentTextVersion: CONSENT_TEXT_VERSION }),
        }),
        deps,
      ),
    );
    const st = (await Promise.all(reqs)).map((r) => r.status);
    expect(new Set(st)).toEqual(new Set([202]));
    expect(mail.sent.length).toBe(2);
    // Two concurrent confirms of the same link: exactly one "first confirmation".
    const token = /#t=([A-Za-z0-9_-]{43})/.exec(mail.sent[0]!.text)![1]!;
    const conf = () =>
      handleConfirm(
        new Request(`${ORIGIN}/api/v1/report-requests/confirm`, {
          method: "POST",
          headers: { origin: ORIGIN, "content-type": "application/json", "x-forwarded-for": "198.18.0.1" },
          body: JSON.stringify({ token }),
        }),
        deps,
      );
    const cs = (await Promise.all(Array.from({ length: 8 }, conf))).map((r) => r.status);
    expect(cs.filter((s) => s === 200).length).toBe(5); // MAX_DOWNLOADS holds under concurrency
  });
});
