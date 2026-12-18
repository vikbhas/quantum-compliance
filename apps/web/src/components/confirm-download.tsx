"use client";

import { useState } from "react";
import { useFragmentToken } from "./fragment-token";

type State = { kind: "idle" | "pending" | "done" } | { kind: "error"; message: string };

/**
 * /report/confirm (plan §2, D3): the token stays in the fragment; GET never confirms. Only a
 * human click POSTs it, which confirms the request and downloads the PDF.
 */
export function ConfirmDownload() {
  const token = useFragmentToken();
  const [state, setState] = useState<State>({ kind: "idle" });

  async function download() {
    if (!token) return;
    setState({ kind: "pending" });
    try {
      const res = await fetch("/api/v1/report-requests/confirm", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ token }),
      });
      if (res.status === 200 && res.headers.get("content-type") === "application/pdf") {
        const blob = await res.blob();
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = "quantumready-tls-report.pdf";
        document.body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(() => URL.revokeObjectURL(url), 10_000);
        setState({ kind: "done" });
        return;
      }
      const message =
        res.status === 429
          ? "Too many attempts. Please try again later."
          : res.status === 404
            ? "This link is invalid, has expired or has been used too often. Request the report again from the check result."
            : "The report could not be downloaded. Please try again later.";
      setState({ kind: "error", message });
    } catch {
      setState({ kind: "error", message: "Network error. Please try again." });
    }
  }

  if (!token) {
    return (
      <p data-testid="confirm-status">
        Open the link from the email we sent you. It contains the code that confirms your address.
      </p>
    );
  }

  return (
    <div>
      <p>Click the button to confirm your email address and download your TLS report as a PDF.</p>
      <button
        type="button"
        onClick={download}
        disabled={state.kind === "pending"}
        className="mt-4 rounded bg-slate-900 px-4 py-2 text-white disabled:opacity-50"
      >
        {state.kind === "pending" ? "Preparing…" : "Download PDF"}
      </button>
      {state.kind === "done" && (
        <div className="mt-4 space-y-2" data-testid="confirm-done">
          <p role="status">Your download has started.</p>
        </div>
      )}
      {state.kind === "error" && (
        <p role="alert" data-testid="confirm-error" className="mt-2 text-red-700">
          {state.message}
        </p>
      )}
    </div>
  );
}
