import { loadEnv } from "@/lib/env";
import { checkSessionRole, type RoleVerdict } from "../db/role-guard";
import { createDb } from "../db/pool";
import { createMailer } from "../mail/mailer";
import { renderTlsReportPdf } from "../report-pdf/render";
import { redisClient } from "../tls-check/deps";
import { jsonLog } from "../tls-check/log";
import { TlsCheckStore, redisKv } from "../tls-check/store";
import { busyResponse, type CheckerUiDeps } from "./handlers";
import { CheckerUiLimiter } from "./rate-limit";
import { redisSendLedger } from "./recipient-ledger";
import { PgReportRequestStore } from "./report-request";
import { PgShareStore } from "./share";
import { PgSnapshotStore } from "./snapshot-store";
import { newConfirmToken, newShareToken } from "./tokens";

/**
 * Wires checker-ui from the validated env (lazily, on the first request, so pages that do not
 * need Postgres work without it). Covered by the Playwright e2e suite; logic is unit-tested.
 *
 * L-5 (SEC-checker-ui-5): in production the session role is checked once before the first
 * request is served. Any login that is more than a plain member of qr_web (J-1) is refused for the
 * life of the process: the API and the OG image answer 503, `/g/{token}` a 200 "unavailable" page;
 * `checker_ui_refused` is logged. A failed check (DB down) is retried on the next request.
 */
let ready: Promise<CheckerUiDeps> | undefined;
let refused = false;

class UnsafeDbRole extends Error {}

async function build(): Promise<CheckerUiDeps> {
  const env = loadEnv();
  if (!env.DATABASE_URL) throw new Error("checker-ui: DATABASE_URL is not set");
  const db = createDb(env.DATABASE_URL);
  if (env.NODE_ENV === "production") {
    let verdict: RoleVerdict;
    try {
      verdict = await checkSessionRole(db);
    } catch (e) {
      // F-7 (TE-checker-ui-r2-5): a failed check (DB down) must not leak this pool; the next
      // request retries with a new one.
      await db.end().catch(() => {});
      throw e;
    }
    if (!verdict.safe) {
      refused = true;
      jsonLog("checker_ui_refused", { outcome: "unsafe_db_role", reason: verdict.reason });
      await db.end();
      throw new UnsafeDbRole();
    }
  }
  const redis = redisClient(env.REDIS_URL);
  const kv = redisKv(redis);
  return {
    results: new TlsCheckStore(kv),
    snapshots: new PgSnapshotStore(db),
    shares: new PgShareStore(db),
    reports: new PgReportRequestStore(db),
    limiter: new CheckerUiLimiter(kv, redisSendLedger(redis)),
    mailer: createMailer(env),
    hmacKey: env.RATE_LIMIT_HMAC_KEY,
    emailHmacKey: env.EMAIL_HMAC_KEY,
    trustedProxyHops: env.TRUSTED_PROXY_HOPS,
    appOrigin: env.APP_ORIGIN,
    shareLinks: env.SHARE_LINKS,
    now: () => new Date(),
    newShareToken,
    newConfirmToken,
    renderPdf: renderTlsReportPdf,
    log: jsonLog,
  };
}

/** The wired deps, or null when checker-ui cannot serve (misconfigured, unsafe DB role, DB down). */
export async function getCheckerUiDeps(): Promise<CheckerUiDeps | null> {
  if (refused) return null;
  ready ??= build();
  try {
    return await ready;
  } catch {
    if (!refused) ready = undefined;
    return null;
  }
}

/** Runs a checker-ui API handler, or answers 503 busy when the deps are unavailable. */
export async function withCheckerUi(fn: (deps: CheckerUiDeps) => Promise<Response>): Promise<Response> {
  const deps = await getCheckerUiDeps();
  return deps ? fn(deps) : busyResponse();
}

/** F-1: true when share links are enabled (SHARE_LINKS; default `disabled` in production). */
export function shareLinksEnabled(): boolean {
  return loadEnv().SHARE_LINKS === "enabled";
}

/** True when the report gate can send email (MAIL_TRANSPORT is not `disabled`). */
export function emailEnabled(): boolean {
  return loadEnv().MAIL_TRANSPORT !== "disabled";
}
