import path from "node:path";

/** Shared e2e constants. Redis DB 15 is reserved for e2e; only feature key prefixes are cleared. */
export const APP_PORT = 3100;
export const APP_ORIGIN = `http://127.0.0.1:${APP_PORT}`;
/**
 * Second `next start` of the same build with the production defaults MAIL_TRANSPORT=disabled
 * (checker-ui flow 7) and SHARE_LINKS unset, i.e. disabled (F-1).
 */
export const MAIL_DISABLED_PORT = 3101;
export const MAIL_DISABLED_ORIGIN = `http://127.0.0.1:${MAIL_DISABLED_PORT}`;
export const WORKER_PORT = 18081;
export const E2E_REDIS_URL = "redis://127.0.0.1:6379/15";
/** Loopback Postgres 17, trust auth, no password (CI service; locally a role/database named qr_e2e). Owner: migrations and test inspection. */
export const E2E_DATABASE_URL = "postgres://qr_e2e@127.0.0.1:5432/qr_e2e";
/**
 * Least-privilege login for the app under test (L-5): member of qr_web, owns nothing. Created by
 * global-setup (needs ADMIN on qr_web: the CI owner is a superuser; locally create it once).
 */
export const E2E_APP_DB_ROLE = "qr_e2e_web";
export const E2E_APP_DATABASE_URL = `postgres://${E2E_APP_DB_ROLE}@127.0.0.1:5432/qr_e2e`;
/** Gitignored; the outbox transport writes one JSON file per email here. */
export const E2E_OUTBOX_DIR = path.resolve(__dirname, "..", ".e2e-outbox");
/** F-1(b): PRIVACY_CONTACT_EMAIL of the e2e stack (reserved e2e fixture domain, never a real mailbox). */
export const E2E_PRIVACY_CONTACT = "privacy@e2e-fixture.eu";
export const PQ_HOST = "pq.e2e-fixture.eu";
export const CLASSICAL_HOST = "classical.e2e-fixture.eu";
/** Redis key prefixes owned by the features under test (cleared before a run). */
export const REDIS_PREFIXES = ["tlscheck:", "share:", "report:", "confirm:"];
