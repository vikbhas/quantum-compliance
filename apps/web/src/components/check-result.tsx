"use client";

import { useEffect, useState } from "react";
import type { TlsCheckResponse } from "@quantumready/shared";
import { ERRORS, GRADE_LABEL, NO_GRADE, REASONS, compatHintFor, pqStatusText, scopeNoteFor } from "@/lib/check-copy";
import { NOT_FOUND_RETRY_DELAYS_MS, nextPollDelay } from "@/lib/poll-schedule";
import { ResultActions } from "./result-actions";

type State =
  | { kind: "loading" }
  | { kind: "not_found" }
  | { kind: "gave_up" }
  | { kind: "result"; data: TlsCheckResponse };

/**
 * Polls the result API with exponential backoff (0.5, 1, 2, 4 s ..., 30 s in total; D-7),
 * retries a 404 three times over 3 s (D-18) and renders the result. Share and PDF actions
 * appear only for a graded result. All text is React-escaped; no raw HTML.
 */
export function CheckResult({
  checkId,
  emailEnabled = false,
  shareEnabled = false,
}: {
  checkId: string;
  emailEnabled?: boolean;
  shareEnabled?: boolean;
}) {
  const [state, setState] = useState<State>({ kind: "loading" });

  useEffect(() => {
    let cancelled = false;
    let attempt = 0;
    let notFoundRetries = 0;
    let timer: ReturnType<typeof setTimeout> | undefined;
    async function poll() {
      let delay: number | null = null;
      try {
        const res = await fetch(`/api/v1/tls-check/${checkId}`, { cache: "no-store" });
        if (cancelled) return;
        if (res.status === 404) {
          const retry = NOT_FOUND_RETRY_DELAYS_MS[notFoundRetries];
          if (retry === undefined) return setState({ kind: "not_found" });
          notFoundRetries += 1;
          delay = retry;
        } else if (res.ok) {
          const data = (await res.json()) as TlsCheckResponse;
          if (cancelled) return;
          setState({ kind: "result", data });
          if (data.status === "completed" || data.status === "failed") return;
        }
      } catch {
        // transient; keep polling
      }
      delay ??= nextPollDelay(attempt++);
      if (delay === null) {
        return setState((s) => (s.kind === "result" && s.data.status !== "queued" && s.data.status !== "running" ? s : { kind: "gave_up" }));
      }
      timer = setTimeout(poll, delay);
    }
    void poll();
    return () => {
      cancelled = true;
      if (timer) clearTimeout(timer);
    };
  }, [checkId]);

  if (state.kind === "not_found") return <p data-testid="check-status">This check was not found or has expired (results are kept for 24 hours).</p>;
  if (state.kind === "gave_up") return <p data-testid="check-status">The check is still running. Refresh this page in a moment.</p>;
  if (state.kind === "loading" || state.data.status === "queued" || state.data.status === "running") {
    return <p data-testid="check-status" aria-live="polite">Checking…</p>;
  }

  const r = state.data;
  const tls = r.tls;
  const note = scopeNoteFor(r);
  const hint = compatHintFor(r);
  return (
    <section aria-live="polite">
      <h2 className="text-xl font-semibold">{r.target}</h2>
      {r.grade ? (
        <>
          <p className="mt-4 text-sm text-slate-600" data-testid="grade-label">
            {GRADE_LABEL}
          </p>
          <p className="mt-1 text-6xl font-bold" data-testid="grade" aria-label={`${GRADE_LABEL}: ${r.grade}`}>
            {r.grade}
          </p>
        </>
      ) : (
        <p className="mt-4 text-2xl font-semibold text-slate-600" data-testid="no-grade">
          {NO_GRADE}
        </p>
      )}
      {note && (
        <p className="mt-3 text-sm text-slate-600" data-testid="scope-note">
          {note}
        </p>
      )}
      {r.error && (
        <p className="mt-4 text-red-700" data-testid="check-error-code">
          {ERRORS[r.error]}
        </p>
      )}
      {hint && (
        <p className="mt-2 text-sm text-slate-600" data-testid="compat-hint">
          {hint}
        </p>
      )}
      {tls && (
        <>
          <p className="mt-4 text-lg" data-testid="pq-status">
            {pqStatusText(tls)}
          </p>
          <dl className="mt-6 grid grid-cols-2 gap-x-6 gap-y-2 text-sm">
            <dt>TLS version</dt>
            <dd data-testid="tls-version">{tls.tlsVersion}</dd>
            <dt>Cipher suite</dt>
            <dd>{tls.cipherSuite}</dd>
            <dt>Key exchange</dt>
            <dd data-testid="kex-group">{tls.kexGroup === "unknown" ? `unknown (${tls.kexGroupId})` : tls.kexGroup}</dd>
            <dt>Certificate key</dt>
            <dd>
              {tls.cert.publicKeyAlgorithm}
              {tls.cert.keySizeBits > 0 ? ` ${tls.cert.keySizeBits}-bit` : ""}
            </dd>
            <dt>Signature</dt>
            <dd>{tls.cert.signatureAlgorithm}</dd>
            <dt>Expires</dt>
            <dd>{tls.cert.notAfter.slice(0, 10)}</dd>
            <dt>Chain trusted</dt>
            <dd>{tls.cert.chainValid ? "yes" : "no"}</dd>
            <dt>Hostname matches</dt>
            <dd>{tls.cert.hostnameMatch ? "yes" : "no"}</dd>
          </dl>
        </>
      )}
      {r.gradeReasons.length > 0 && (
        <ul className="mt-6 list-disc pl-6" data-testid="grade-reasons">
          {r.gradeReasons.map((g) => (
            <li key={g}>{REASONS[g]}</li>
          ))}
        </ul>
      )}
      {r.findings.length > 0 && (
        <ul className="mt-6 space-y-3" data-testid="findings">
          {r.findings.map((f) => (
            <li key={f.id}>
              <p className="font-medium">
                [{f.severity}] {f.title}
              </p>
              {f.remediation && <p className="text-sm text-slate-600">{f.remediation}</p>}
            </li>
          ))}
        </ul>
      )}
      {r.grade && <ResultActions checkId={r.scanId} shareEnabled={shareEnabled} emailEnabled={emailEnabled} />}
    </section>
  );
}
