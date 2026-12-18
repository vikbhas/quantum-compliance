import { parse } from "pg-connection-string";
import { describe, expect, it } from "vitest";
import { databaseUrlProblem } from "./database-url";
import { parseEnv } from "./env";

/**
 * M-3 (TE-checker-ui-4, SEC-checker-ui-3, DA-checker-ui-6): the DATABASE_URL TLS rule is checked on
 * what pg actually uses (pg-connection-string.parse), in every NODE_ENV.
 */
const LOOPBACK = new Set(["localhost", "127.0.0.1", "::1"]);

/** What pg will do with the URL (copied from the TE proof). */
function effective(url: string): { host: string | undefined; tls: "off" | "unverified" | "verified" } {
  const c = parse(url) as { host?: string; ssl?: unknown };
  const ssl = c.ssl as boolean | { rejectUnauthorized?: boolean } | undefined;
  const tls = !ssl ? "off" : typeof ssl === "object" && ssl.rejectUnauthorized === false ? "unverified" : "verified";
  return { host: c.host, tls };
}

const base = {
  NEXT_PUBLIC_APP_URL: "https://quantumready.example",
  REDIS_URL: "rediss://redis.internal:6380",
  TLS_WORKER_TOKEN: "t".repeat(40),
  RATE_LIMIT_HMAC_KEY: "r".repeat(64),
  TRUSTED_PROXY_HOPS: "1",
  // F-1(b): required in production since round 3.
  PRIVACY_CONTACT_EMAIL: "privacy@e2e-fixture.eu",
};
const ENVS = [{ NODE_ENV: "production" }, {}, { NODE_ENV: "development" }, { NODE_ENV: "test" }];

const REJECTED: [string, string][] = [
  // The 4 TE-checker-ui-4 PROOF URLs.
  ["TE-4 duplicate sslmode, last=disable", "postgres://qr_web@db.internal:5432/qr?sslmode=require&sslmode=disable"],
  ["TE-4 duplicate sslmode, last=no-verify", "postgres://qr_web@db.internal:5432/qr?sslmode=verify-full&sslmode=no-verify"],
  ["TE-4 host= overrides a loopback URL host", "postgres://qr_web@localhost:5432/qr?host=db.internal"],
  ["TE-4 uselibpqcompat require", "postgres://qr_web@db.internal:5432/qr?sslmode=require&uselibpqcompat=true"],
  // The 2 SEC-checker-ui-3 URLs.
  ["SEC-3 ssl=0 with sslmode=require", "postgres://qr_web@db.internal:5432/qr?sslmode=require&ssl=0"],
  ["SEC-3 hostaddr override", "postgres://qr_web@db.internal:5432/qr?sslmode=verify-full&hostaddr=203.0.113.9"],
  // Remote without sslmode, and the old `require` (its meaning changes in pg 9).
  ["remote, no sslmode", "postgres://qr_web@db.internal:5432/qr"],
  ["remote, sslmode=require", "postgres://qr_web@db.internal:5432/qr?sslmode=require"],
  ["remote, sslmode=prefer", "postgres://qr_web@db.internal/qr?sslmode=prefer"],
  ["remote, no-verify", "postgres://qr@10.0.0.9/qr?sslmode=no-verify"],
  ["port parameter", "postgres://qr@db.internal/qr?sslmode=verify-full&port=6543"],
  ["sslcert parameter", "postgres://qr@db.internal/qr?sslmode=verify-full&sslcert=/x.pem"],
  ["options parameter", "postgres://qr@127.0.0.1/qr?options=-c%20role%3Dpostgres"],
  ["relative sslrootcert", "postgres://qr@db.internal/qr?sslmode=verify-full&sslrootcert=ca.pem"],
  ["unix socket path", "postgres://qr@%2Ftmp/qr"],
  ["invalid percent escape (pg re-encodes it)", "postgres://qr:a%zz@db.internal/qr?sslmode=verify-full"],
  ["not postgres", "mysql://db/x"],
];

const ACCEPTED = [
  "postgres://qr@127.0.0.1:5432/qr",
  "postgresql://qr@localhost/qr",
  "postgres://qr@[::1]/qr",
  "postgres://qr_web@db.internal:5432/qr?sslmode=verify-full",
  "postgres://qr_web@db.internal:5432/qr?sslmode=verify-full&sslrootcert=/etc/ssl/supabase-ca.crt",
  "postgres://qr_web@db.internal/qr?sslmode=verify-full&application_name=qr&connect_timeout=5",
  "postgres://qr_web:p%40ss@db.internal/qr?sslmode=verify-full",
];

describe("M-3: databaseUrlProblem (pg-connection-string semantics)", () => {
  it.each(REJECTED)("rejects %s", (_n, url) => {
    expect(databaseUrlProblem(url)).not.toBeNull();
  });

  it.each(ACCEPTED)("accepts %s, and pg then connects to loopback or with verified TLS", (url) => {
    expect(databaseUrlProblem(url)).toBeNull();
    const eff = effective(url.replace(/&?sslrootcert=[^&]*/, ""));
    expect(LOOPBACK.has(eff.host ?? "") || eff.tls === "verified").toBe(true);
  });

  it("never reads the sslrootcert file while validating", () => {
    expect(databaseUrlProblem("postgres://q@db.internal/qr?sslmode=verify-full&sslrootcert=/nonexistent/ca.pem")).toBeNull();
  });
});

describe("M-3 / DA-checker-ui-6: env.ts applies the rule in every NODE_ENV", () => {
  for (const env of ENVS) {
    const label = env.NODE_ENV ?? "unset";
    it.each(REJECTED.filter(([, u]) => u.startsWith("postgres")))(`NODE_ENV=${label}: rejects %s`, (_n, url) => {
      expect(() => parseEnv({ ...base, ...env, DATABASE_URL: url })).toThrowError(/DATABASE_URL/);
    });
    it(`NODE_ENV=${label}: accepts loopback without TLS and verify-full with/without sslrootcert`, () => {
      for (const url of ACCEPTED) expect(parseEnv({ ...base, ...env, DATABASE_URL: url }).DATABASE_URL).toBe(url);
    });
  }

  it("the error never echoes the URL", () => {
    try {
      parseEnv({ DATABASE_URL: "postgres://u:hunter2-not-a-secret@db.internal/qr" });
      expect.unreachable();
    } catch (e) {
      expect((e as Error).message).not.toContain("hunter2");
    }
  });
});
