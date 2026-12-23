import { TlsCheckResponseSchema, type Locale, type TlsCheckResponse } from "@quantumready/shared";
import type { Db } from "../db/pool";
import { MAX_DOWNLOADS, RETENTION, addMs } from "./retention-policy";

/**
 * report_requests (plan §3, D3/S2): one row per double-opt-in request. Only the SHA-256 of
 * the 256-bit confirm token is stored, and no email address at all (M-1(e)): the row keeps
 * the P-RCPT recipient key (hex HMAC of the canonical address) to find the ledger entry when
 * the request is confirmed.
 */
export interface NewReportRequest {
  /** Random UUID, also the P-RCPT ledger member. */
  id: string;
  snapshotId: string;
  /** Hex HMAC-SHA256(EMAIL_HMAC_KEY, canonical email); never the address. */
  recipientKey: string;
  locale: Locale;
  consentTextVersion: string;
  confirmTokenHash: Buffer;
}

export interface ConfirmedDownload {
  result: TlsCheckResponse;
  locale: Locale;
  /** Set only on the first confirmation: the P-RCPT entry that stops counting as unconfirmed. */
  firstConfirmation: { requestId: string; recipientKey: string } | null;
}

export interface ReportRequestStore {
  /**
   * Inserts the pending row, runs `send` and commits only if `send` succeeds (P-RCPT step 4).
   * If `send` throws, no row exists afterwards; the role needs no DELETE privilege for that.
   * `send` must end well before 30 s: then the server ends the waiting transaction (p7-6, db/pool.ts), and the row of a sent email is lost.
   */
  create(r: NewReportRequest, now: Date, send: () => Promise<void>): Promise<void>;
  /**
   * Counts one download. A pending request is confirmed (within 24 h of creation) and its
   * retention becomes 7 days. Null for an unknown, expired or exhausted (5 downloads) token:
   * one answer for all.
   */
  confirm(tokenHash: Buffer, now: Date): Promise<ConfirmedDownload | null>;
}

interface ConfirmRow {
  was_pending: boolean;
  id: string;
  recipient_key: string;
  locale: Locale;
  result: unknown;
}

export class PgReportRequestStore implements ReportRequestStore {
  constructor(private readonly db: Db) {}

  create(r: NewReportRequest, now: Date, send: () => Promise<void>): Promise<void> {
    return this.db.transaction(async (tx) => {
      await tx.query(
        `INSERT INTO public.report_requests
           (id, snapshot_id, recipient_key, locale, consent_text_version, confirm_token_hash, status, created_at, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, 'pending', $7, $8)`,
        [r.id, r.snapshotId, r.recipientKey, r.locale, r.consentTextVersion, r.confirmTokenHash, now, addMs(now, RETENTION.pendingRequestMs)],
      );
      await send();
    });
  }

  async confirm(tokenHash: Buffer, now: Date): Promise<ConfirmedDownload | null> {
    // One atomic UPDATE decides validity and counts the download (no check-then-act race).
    const { rows } = await this.db.query<ConfirmRow>(
      `WITH target AS (
         SELECT r.id, r.status OPERATOR(pg_catalog.=) 'pending' AS was_pending
         FROM public.report_requests r
         WHERE r.confirm_token_hash OPERATOR(pg_catalog.=) $1
           AND r.downloads OPERATOR(pg_catalog.<) $5
           AND ((r.status OPERATOR(pg_catalog.=) 'pending' AND r.created_at OPERATOR(pg_catalog.>) $3)
             OR (r.status OPERATOR(pg_catalog.=) 'confirmed' AND r.confirmed_at OPERATOR(pg_catalog.>) $4))
         FOR UPDATE
       )
       UPDATE public.report_requests r SET
         downloads = r.downloads OPERATOR(pg_catalog.+) 1,
         status = 'confirmed',
         confirmed_at = COALESCE(r.confirmed_at, $2),
         expires_at = CASE WHEN target.was_pending THEN $6 ELSE r.expires_at END
       FROM target, public.check_snapshots s
       WHERE r.id OPERATOR(pg_catalog.=) target.id AND s.id OPERATOR(pg_catalog.=) r.snapshot_id AND s.expires_at OPERATOR(pg_catalog.>) $2
       RETURNING target.was_pending, r.id, r.recipient_key, r.locale, s.result`,
      [
        tokenHash,
        now,
        addMs(now, -RETENTION.confirmLinkValidMs),
        addMs(now, -RETENTION.confirmedRequestMs),
        MAX_DOWNLOADS,
        addMs(now, RETENTION.confirmedRequestMs),
      ],
    );
    const row = rows[0];
    if (!row) return null;
    return {
      result: TlsCheckResponseSchema.parse(row.result),
      locale: row.locale,
      firstConfirmation: row.was_pending ? { requestId: row.id, recipientKey: row.recipient_key } : null,
    };
  }
}
