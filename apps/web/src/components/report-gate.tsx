"use client";

import Link from "next/link";
import { useState, type FormEvent } from "react";
import { CONSENT_TEXT_VERSION, type Locale } from "@quantumready/shared";
import { consentCopy } from "@/lib/consent-copy";

type State = { kind: "idle" | "pending" | "sent" } | { kind: "error"; message: string };

/**
 * Email-gated PDF report (plan §3): double opt-in. No marketing consent is collected and the
 * address is not stored (plan change request 9).
 */
export function ReportGate({ checkId }: { checkId: string }) {
  const [email, setEmail] = useState("");
  const [locale, setLocale] = useState<Locale>("en");
  const [state, setState] = useState<State>({ kind: "idle" });
  const copy = consentCopy(locale);

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    setState({ kind: "pending" });
    try {
      const res = await fetch("/api/v1/report-requests", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ checkId, email, locale, consentTextVersion: CONSENT_TEXT_VERSION }),
      });
      const body = (await res.json().catch(() => ({}))) as { error?: string; retryAfterSeconds?: number };
      if (res.status === 202) return setState({ kind: "sent" });
      const message =
        res.status === 400
          ? "Enter a valid email address (no spaces or special characters, a public domain)."
          : res.status === 429
            ? `Too many requests. Please try again in ${Math.ceil((Number(body.retryAfterSeconds) || 3600) / 60)} minutes.`
            : body.error === "email_disabled"
              ? "The PDF report by email is not available yet."
              : "The request could not be sent. Please try again later.";
      setState({ kind: "error", message });
    } catch {
      setState({ kind: "error", message: "Network error. Please try again." });
    }
  }

  if (state.kind === "sent") {
    return (
      <p data-testid="report-sent" role="status" className="rounded bg-slate-100 p-4">
        {copy.sent}
      </p>
    );
  }

  return (
    <form onSubmit={onSubmit} data-testid="report-gate" noValidate>
      <h3 className="text-lg font-semibold">Get the PDF report</h3>
      <div className="mt-3 flex flex-col gap-3 sm:flex-row">
        <label htmlFor="report-email" className="sr-only">
          {copy.emailLabel}
        </label>
        <input
          id="report-email"
          name="email"
          type="email"
          autoComplete="email"
          maxLength={254}
          required
          placeholder="you@company.eu"
          value={email}
          onChange={(e) => setEmail(e.target.value)}
          className="flex-1 rounded border border-slate-300 px-3 py-2"
        />
        <label htmlFor="report-locale" className="sr-only">
          {copy.languageLabel}
        </label>
        <select
          id="report-locale"
          value={locale}
          onChange={(e) => setLocale(e.target.value === "de" ? "de" : "en")}
          className="rounded border border-slate-300 px-3 py-2"
        >
          <option value="en">English</option>
          <option value="de">Deutsch</option>
        </select>
      </div>
      <p className="mt-3 text-sm text-slate-600" data-testid="consent-notice">
        {copy.notice}{" "}
        <Link href="/privacy" className="underline">
          {copy.privacyLink}
        </Link>
      </p>
      <button type="submit" disabled={state.kind === "pending"} className="mt-4 rounded bg-slate-900 px-4 py-2 text-white disabled:opacity-50">
        {state.kind === "pending" ? "Sending…" : copy.submit}
      </button>
      {state.kind === "error" && (
        <p role="alert" data-testid="report-error" className="mt-2 text-red-700">
          {state.message}
        </p>
      )}
    </form>
  );
}
