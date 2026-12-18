"use client";

import { useState } from "react";

type State = { kind: "idle" | "pending" } | { kind: "done"; url: string; expiresAt: string } | { kind: "error"; message: string };

const MESSAGES: Record<number, string> = {
  409: "This check has no grade yet, so it cannot be shared.",
  404: "This check was not found or has expired.",
  403: "This request was blocked. Reload the page and try again.",
};

/**
 * Opt-in share link (plan §2): creates an unguessable link to a snapshot of the grade.
 * Nothing is shared until the visitor clicks. The URL comes from the server (APP_ORIGIN).
 */
export function ShareButton({ checkId }: { checkId: string }) {
  const [state, setState] = useState<State>({ kind: "idle" });
  const [copied, setCopied] = useState(false);

  async function create() {
    setState({ kind: "pending" });
    try {
      const res = await fetch("/api/v1/shares", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ checkId }),
      });
      const body = (await res.json().catch(() => ({}))) as { shareUrl?: string; expiresAt?: string; error?: string };
      if (res.status === 201 && body.shareUrl && body.expiresAt && /^https?:\/\/[^/]+\/g\/[A-Za-z0-9_-]{22}$/.test(body.shareUrl)) {
        setState({ kind: "done", url: body.shareUrl, expiresAt: body.expiresAt });
        return;
      }
      const message =
        res.status === 429
          ? body.error === "share_limit"
            ? "This result already has the maximum number of share links."
            : "Too many share links. Please try again later."
          : (MESSAGES[res.status] ?? "The share link could not be created. Please try again later.");
      setState({ kind: "error", message });
    } catch {
      setState({ kind: "error", message: "Network error. Please try again." });
    }
  }

  async function copy(url: string) {
    try {
      await navigator.clipboard.writeText(url);
      setCopied(true);
    } catch {
      setCopied(false);
    }
  }

  return (
    <div data-testid="share">
      <h3 className="text-lg font-semibold">Share this grade</h3>
      <p className="mt-1 text-sm text-slate-600">
        Creates a public link to a snapshot of this grade (domain, grade and TLS facts only, no personal data). Anyone with the
        link can see it for 30 days. Search engines are asked not to index it.
      </p>
      {state.kind === "done" ? (
        <div className="mt-3 flex flex-col gap-2 sm:flex-row">
          <label htmlFor="share-url" className="sr-only">
            Share link
          </label>
          <input
            id="share-url"
            data-testid="share-url"
            readOnly
            value={state.url}
            className="flex-1 rounded border border-slate-300 px-3 py-2 font-mono text-sm"
          />
          <button type="button" onClick={() => copy(state.url)} className="rounded border border-slate-900 px-4 py-2">
            {copied ? "Copied" : "Copy link"}
          </button>
        </div>
      ) : (
        <button
          type="button"
          onClick={create}
          disabled={state.kind === "pending"}
          className="mt-3 rounded bg-slate-900 px-4 py-2 text-white disabled:opacity-50"
        >
          {state.kind === "pending" ? "Creating link…" : "Create share link"}
        </button>
      )}
      {state.kind === "error" && (
        <p role="alert" data-testid="share-error" className="mt-2 text-red-700">
          {state.message}
        </p>
      )}
    </div>
  );
}
