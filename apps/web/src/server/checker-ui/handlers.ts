import { randomUUID } from "node:crypto";
import {
  ConfirmRequestSchema,
  ReportRequestSchema,
  ShareCreateRequestSchema,
  ShareTokenSchema,
  toSharedGrade,
  type Locale,
  type SharedGrade,
  type TlsCheckResponse,
} from "@quantumready/shared";
import type { z } from "zod";
import type { Mailer } from "../mail/mailer";
import { readCapped } from "../tls-check/handlers";
import type { Logger } from "../tls-check/log";
import { logClientKey, type LimitResult } from "../tls-check/rate-limit";
import type { TlsCheckStore } from "../tls-check/store";
import { clientIdFor, recipientKey, type CheckerUiLimiter, type ClientId } from "./rate-limit";
import type { ReportRequestStore } from "./report-request";
import type { ShareStore } from "./share";
import type { SnapshotStore } from "./snapshot-store";
import { hashToken } from "./tokens";
import { confirmUrl, shareUrl } from "./urls";

/** Plan §4: request bodies are small JSON objects (<= 2 KiB). */
export const MAX_BODY_BYTES = 2048;
export const PDF_FILENAME = "quantumready-tls-report.pdf";

export interface CheckerUiDeps {
  /** The existing tls-check result store (Redis, 24 h). */
  results: Pick<TlsCheckStore, "getResult">;
  snapshots: SnapshotStore;
  shares: ShareStore;
  reports: ReportRequestStore;
  limiter: CheckerUiLimiter;
  mailer: Mailer;
  hmacKey: string;
  emailHmacKey: string;
  trustedProxyHops: number;
  /** Exact origin that may POST, and the only base for absolute URLs (T5/T6). */
  appOrigin: string;
  /** F-1: SHARE_LINKS. When `disabled`, share creation is 503 and every share lookup is not_found. */
  shareLinks: "enabled" | "disabled";
  now: () => Date;
  newShareToken: () => string;
  newConfirmToken: () => string;
  renderPdf: (grade: SharedGrade, locale: Locale) => Promise<Uint8Array>;
  log: Logger;
}

const BASE_HEADERS = { "Cache-Control": "no-store", "X-Robots-Tag": "noindex" };

function reply(status: number, body: unknown, headers: Record<string, string> = {}): Response {
  return Response.json(body, { status, headers: { ...BASE_HEADERS, ...headers } });
}

const busy = () => reply(503, { error: "busy" });
/** 503 busy with the standard headers (also used when the deps cannot be wired). */
export const busyResponse = busy;
/** F-1: 503 share_disabled (SHARE_LINKS=disabled; also answered before the deps are wired). */
export const shareDisabledResponse = () => reply(503, { error: "share_disabled" });
const invalid = () => reply(400, { error: "invalid_request" });
const notFound = () => reply(404, { error: "not_found" });
const limited = (l: Extract<LimitResult, { ok: false }>) =>
  reply(429, { error: "rate_limited", retryAfterSeconds: l.retryAfterSeconds }, { "Retry-After": String(l.retryAfterSeconds) });

class BadRequest extends Error {}

/** Same-origin JSON only (T5): exact Origin, application/json, <= 2 KiB. */
async function readJson<S extends z.ZodType>(req: Request, schema: S): Promise<z.infer<S>> {
  const type = (req.headers.get("content-type") ?? "").split(";")[0]?.trim().toLowerCase();
  if (type !== "application/json") throw new BadRequest();
  const raw = await readCapped(req, MAX_BODY_BYTES);
  if (raw === null) throw new BadRequest();
  let body: unknown;
  try {
    body = JSON.parse(raw);
  } catch {
    throw new BadRequest();
  }
  const parsed = schema.safeParse(body);
  if (!parsed.success) throw new BadRequest();
  return parsed.data;
}

function client(req: Request, deps: CheckerUiDeps): { id: ClientId; log: string } {
  const id = clientIdFor(req.headers, deps.trustedProxyHops, deps.hmacKey, deps.now());
  return { id, log: id === "unidentified" ? "unidentified" : logClientKey(id.key) };
}

const sameOrigin = (req: Request, deps: CheckerUiDeps) => req.headers.get("origin") === deps.appOrigin;

type Graded = { kind: "ok"; result: TlsCheckResponse } | { kind: "not_found" } | { kind: "not_ready" };

/** A check result that can be shared or reported: finished and graded. */
async function gradedResult(checkId: string, deps: CheckerUiDeps): Promise<Graded> {
  const result = await deps.results.getResult(checkId);
  if (!result) return { kind: "not_found" };
  return toSharedGrade(result) ? { kind: "ok", result } : { kind: "not_ready" };
}

/** POST /api/v1/shares {checkId} -> 201 {shareUrl, expiresAt} */
export async function handleCreateShare(req: Request, deps: CheckerUiDeps): Promise<Response> {
  if (deps.shareLinks !== "enabled") return shareDisabledResponse();
  if (!sameOrigin(req, deps)) return reply(403, { error: "forbidden_origin" });
  try {
    const c = client(req, deps);
    const limit = await deps.limiter.share(c.id);
    if (!limit.ok) return limited(limit);
    const { checkId } = await readJson(req, ShareCreateRequestSchema);
    const graded = await gradedResult(checkId, deps);
    if (graded.kind === "not_found") return notFound();
    if (graded.kind === "not_ready") return reply(409, { error: "not_ready" });
    const now = deps.now();
    const snapshot = await deps.snapshots.upsert(graded.result, now);
    const token = deps.newShareToken();
    if ((await deps.shares.create(snapshot, hashToken(token), now)) === "limit") {
      deps.log("share_rejected", { checkId, client: c.log, outcome: "share_limit" });
      return reply(429, { error: "share_limit" });
    }
    deps.log("share_created", { checkId, client: c.log, outcome: "created" });
    return reply(201, { shareUrl: shareUrl(deps.appOrigin, token), expiresAt: snapshot.expiresAt.toISOString() });
  } catch (e) {
    if (e instanceof BadRequest) return invalid();
    deps.log("share_error", { outcome: "busy" });
    return busy();
  }
}

/**
 * POST /api/v1/report-requests -> 202 {status: "confirmation_sent"} (also on a silent recipient-cap
 * drop). Order (P-RCPT step 4): client limit, body, graded check, then one atomic ledger step that
 * checks the global ceiling (503, before any recipient state is touched) and the recipient caps
 * (silent 202) and reserves the send; then the row is inserted and the email sent in one DB
 * transaction. Any failure after the reservation releases it and leaves no row.
 */
export async function handleReportRequest(req: Request, deps: CheckerUiDeps): Promise<Response> {
  if (!sameOrigin(req, deps)) return reply(403, { error: "forbidden_origin" });
  if (!deps.mailer.enabled) return reply(503, { error: "email_disabled" });
  const sent = () => reply(202, { status: "confirmation_sent" });
  try {
    const c = client(req, deps);
    const limit = await deps.limiter.report(c.id);
    if (!limit.ok) return limited(limit);
    const body = await readJson(req, ReportRequestSchema);
    const graded = await gradedResult(body.checkId, deps);
    if (graded.kind === "not_found") return notFound();
    if (graded.kind === "not_ready") return reply(409, { error: "not_ready" });

    const rcpt = recipientKey(body.email, deps.emailHmacKey);
    const rcptRef = rcpt.slice(0, 16);
    const requestId = randomUUID();
    const { outcome, reservation } = await deps.limiter.reserveSend(rcpt, requestId);
    if (outcome === "global_full") {
      deps.log("report_request_rejected", { checkId: body.checkId, client: c.log, outcome: "global_email_cap" });
      return busy();
    }
    // D1: no oracle. A capped recipient gets the same 202, but no row and no email.
    if (outcome === "recipient_capped") {
      deps.log("report_request_dropped", { checkId: body.checkId, client: c.log, rcptRef, outcome: "recipient_capped" });
      return sent();
    }

    let mailed = false;
    try {
      const now = deps.now();
      const snapshot = await deps.snapshots.upsert(graded.result, now);
      const token = deps.newConfirmToken();
      await deps.reports.create(
        {
          id: requestId,
          snapshotId: snapshot.id,
          recipientKey: rcpt,
          locale: body.locale,
          consentTextVersion: body.consentTextVersion,
          confirmTokenHash: hashToken(token),
        },
        now,
        async () => {
          await deps.mailer.send({ to: body.email, template: "report_confirm", locale: body.locale, confirmUrl: confirmUrl(deps.appOrigin, token) });
          mailed = true;
        },
      );
    } catch (e) {
      // An email that went out stays counted, even if the commit failed afterwards.
      if (!mailed) {
        await deps.limiter.releaseSend(reservation).catch(() => deps.log("report_request_release_error", { rcptRef, outcome: "release_failed" }));
      }
      throw e;
    }
    deps.log("report_request_sent", { checkId: body.checkId, client: c.log, rcptRef, outcome: "confirmation_sent" });
    return sent();
  } catch (e) {
    if (e instanceof BadRequest) return invalid();
    deps.log("report_request_error", { outcome: "busy" });
    return busy();
  }
}

/** POST /api/v1/report-requests/confirm {token} -> 200 application/pdf | 404 (one code for every failure). */
export async function handleConfirm(req: Request, deps: CheckerUiDeps): Promise<Response> {
  if (!sameOrigin(req, deps)) return reply(403, { error: "forbidden_origin" });
  try {
    const c = client(req, deps);
    const limit = await deps.limiter.confirm(c.id);
    if (!limit.ok) return limited(limit);
    let token: string;
    try {
      token = (await readJson(req, ConfirmRequestSchema)).token;
    } catch (e) {
      if (e instanceof BadRequest) return notFound();
      throw e;
    }
    const download = await deps.reports.confirm(hashToken(token), deps.now());
    const grade = download ? toSharedGrade(download.result) : null;
    if (!download || !grade) {
      deps.log("report_confirm_rejected", { client: c.log, outcome: "not_found" });
      return notFound();
    }
    const first = download.firstConfirmation;
    if (first) {
      // P-RCPT: a confirmed send stops counting toward the unconfirmed cap. Best effort: if Redis
      // fails here, the entry simply keeps counting until it leaves the 7-day window.
      await deps.limiter
        .sendConfirmed(first.recipientKey, first.requestId)
        .catch(() => deps.log("report_confirm_ledger_error", { rcptRef: first.recipientKey.slice(0, 16), outcome: "ledger_failed" }));
    }
    const pdf = await deps.renderPdf(grade, download.locale);
    deps.log("report_downloaded", { client: c.log, outcome: "downloaded" });
    return new Response(Buffer.from(pdf), {
      status: 200,
      headers: {
        ...BASE_HEADERS,
        "Content-Type": "application/pdf",
        "Content-Disposition": `attachment; filename="${PDF_FILENAME}"`,
        "Content-Length": String(pdf.byteLength),
      },
    });
  } catch {
    deps.log("report_confirm_error", { outcome: "busy" });
    return busy();
  }
}

export type SharedGradeLookup =
  | { kind: "ok"; grade: SharedGrade; snapshotId: string; expiresAt: Date }
  | { kind: "not_found" }
  | { kind: "rate_limited" }
  | { kind: "unavailable" };

/** Data for GET /g/{token} and its OG image (S1): rate-limited, uniform not_found. */
export async function loadSharedGrade(token: string, headers: Headers, deps: CheckerUiDeps): Promise<SharedGradeLookup> {
  if (deps.shareLinks !== "enabled") return { kind: "not_found" };
  try {
    const id = clientIdFor(headers, deps.trustedProxyHops, deps.hmacKey, deps.now());
    if (!(await deps.limiter.view(id)).ok) return { kind: "rate_limited" };
    if (!ShareTokenSchema.safeParse(token).success) return { kind: "not_found" };
    const snapshot = await deps.shares.find(hashToken(token), deps.now());
    const grade = snapshot ? toSharedGrade(snapshot.result) : null;
    return snapshot && grade ? { kind: "ok", grade, snapshotId: snapshot.id, expiresAt: snapshot.expiresAt } : { kind: "not_found" };
  } catch {
    return { kind: "unavailable" };
  }
}
