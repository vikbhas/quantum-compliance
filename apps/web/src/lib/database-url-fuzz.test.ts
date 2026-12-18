import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { Client } from "pg";
import { describe, expect, it } from "vitest";
import { databaseUrlProblem } from "@/lib/database-url";

/**
 * Round 2 (test-engineer), M-3. Invariant checked against what node-postgres ITSELF builds
 * (Client#connectionParameters, i.e. what the Pool connects with), not against
 * pg-connection-string alone:
 *
 *   databaseUrlProblem(url) === null  =>  the host pg connects to is loopback, OR
 *                                         ssl is an object whose rejectUnauthorized !== false
 *                                         and has no checkServerIdentity override.
 *
 * (PG* environment variables are not varied: the env lint bans process.env, and pg reads PGHOST/PGSSLMODE
 * only when the parsed URL leaves host/ssl undefined, which the validator never accepts off loopback.)
 */
/** The ConnectionParameters node-postgres builds for a Client (no connection is opened). */
function pgParams(connectionString: string): { host: string; ssl: unknown } {
  return (new Client({ connectionString }) as unknown as { connectionParameters: { host: string; ssl: unknown } }).connectionParameters;
}

const dir = mkdtempSync(path.join(tmpdir(), "qr-dburl-"));
const ca = path.join(dir, "ca.pem");
writeFileSync(ca, "-----BEGIN CERTIFICATE-----\nMA==\n-----END CERTIFICATE-----\n");

const LOOPBACK = new Set(["localhost", "127.0.0.1", "::1"]);

const CANDIDATES = [
  // baseline
  "postgres://u:p@db.example.eu:5432/app?sslmode=verify-full",
  `postgres://u:p@db.example.eu:5432/app?sslmode=verify-full&sslrootcert=${ca}`,
  "postgres://u:p@localhost/app",
  "postgres://u:p@[::1]/app",
  "postgres://u:p@127.0.0.1/app",
  // duplicate / encoded keys
  "postgres://u:p@db.example.eu/app?sslmode=verify-full&ssl%6Dode=disable",
  "postgres://u:p@db.example.eu/app?sslmode=verify-full&sslmode=disable",
  "postgres://u:p@db.example.eu/app?sslmode=verify-full&SSLMODE=disable",
  "postgres://u:p@db.example.eu/app?sslmode=verify-full&ssl=0",
  "postgres://u:p@db.example.eu/app?sslmode=verify-full&ssl=no-verify",
  "postgres://u:p@db.example.eu/app?sslmode=verify-full&uselibpqcompat=true",
  "postgres://u:p@db.example.eu/app?sslmode=verify-full&sslnegotiation=direct",
  "postgres://u:p@db.example.eu/app?sslmode=verify-full&options=-c%20role%3Dpostgres",
  "postgres://u:p@db.example.eu/app?sslmode=verify%2Dfull",
  "postgres://u:p@db.example.eu/app?sslmode=verify-full%00",
  "postgres://u:p@db.example.eu/app?sslmode=Verify-Full",
  "postgres://u:p@db.example.eu/app?sslmode=no-verify",
  // host confusion
  "postgres://u:p@localhost/app?host=db.example.eu",
  "postgres://u:p@localhost/app?hostaddr=203.0.113.5",
  "postgres://u:p@localhost%2Eevil.example/app",
  "postgres://u:p@localhost%00.evil.example/app",
  "postgres://u:p@127.0.0.1%2F..%2Fdb.example.eu/app",
  "postgres://u:p@%6c%6f%63%61%6c%68%6f%73%74/app",
  "postgres://u:p@LOCALHOST/app",
  "postgres://u:p@localhost./app",
  "postgres://u:p@127.1/app",
  "postgres://u:p@[::ffff:127.0.0.1]/app",
  "postgres://u:p@[0:0:0:0:0:0:0:1]/app",
  "postgres://localhost@db.example.eu/app",
  "postgres://db.example.eu#@localhost/app",
  "postgres://u:p@db.example.eu\\@localhost/app",
  "postgres://u:p@local\nhost/app",
  "postgres://u:p@local\thost/app",
  "postgres://u:p@db.example.eu/app?\u0000sslmode=verify-full",
  "postgres://u:p@%2Ftmp/app",
  "postgres:///app?host=/tmp",
  "postgres://@/app",
  "postgres:/app",
  "postgres:app",
  "socket://localhost/app",
  "postgresql://u:p@db.example.eu,localhost/app?sslmode=verify-full",
  "postgresql://u:p@localhost,db.example.eu/app",
  "postgres://u:p@localhost:5432@db.example.eu/app",
  "postgres://u:p@db.example.eu/app?sslmode=verify-full&sslrootcert=/dev/null",
  "postgres://u:p@db.example.eu/app?sslmode=verify-full&sslrootcert=./rel.pem",
  "postgres://u:p@db.example.eu/app?sslmode=verify-full&application_name=x&connect_timeout=1",
  "postgres://u p@localhost/app",
  "postgres://u:p@localhost/app%zz",
];

describe("round 2: DATABASE_URL validator agrees with node-postgres' own connection parameters", () => {
  for (const url of CANDIDATES) {
    it(JSON.stringify(url), () => {
      {
        const problem = databaseUrlProblem(url);
        if (problem !== null) return; // rejected: safe by definition
        const cp = pgParams(url);
        if (LOOPBACK.has(cp.host)) return;
        const ssl = cp.ssl as { rejectUnauthorized?: boolean; checkServerIdentity?: unknown } | boolean | undefined;
        expect(typeof ssl, `${url} accepted; pg host=${cp.host}`).toBe("object");
        expect((ssl as { rejectUnauthorized?: boolean }).rejectUnauthorized).not.toBe(false);
        expect((ssl as { checkServerIdentity?: unknown }).checkServerIdentity).toBeUndefined();
      }
    });
  }

  it("does not throw on any candidate and never echoes the URL (no credential leak in the reason)", () => {
    for (const url of CANDIDATES) {
      const p = databaseUrlProblem(url);
      if (p !== null) {
        expect(p).not.toContain("u:p");
        expect(p).not.toContain("example");
      }
    }
  });
});
