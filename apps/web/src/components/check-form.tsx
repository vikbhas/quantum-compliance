"use client";

import { useRouter } from "next/navigation";
import { useState, type FormEvent } from "react";

const MESSAGES: Record<number, string> = {
  400: "Enter a public domain name such as example.com. IP addresses, ports, URLs and internal names are not allowed.",
  403: "This request was blocked. Reload the page and try again.",
  503: "The checker is busy. Please try again in a minute.",
};

/** Free TLS check form. Validation happens on the server; this only reports the outcome. */
export function CheckForm() {
  const router = useRouter();
  const [host, setHost] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [pending, setPending] = useState(false);

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setPending(true);
    try {
      const res = await fetch("/api/v1/tls-check", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ host }),
      });
      const body = (await res.json().catch(() => ({}))) as { checkId?: string; retryAfterSeconds?: number };
      if (res.status === 202 && body.checkId && /^[0-9a-f-]{36}$/.test(body.checkId)) {
        router.push(`/check/${body.checkId}`);
        return;
      }
      if (res.status === 429) {
        setError(`Too many checks. Please try again in ${Number(body.retryAfterSeconds) || 60} seconds.`);
      } else {
        setError(MESSAGES[res.status] ?? "Something went wrong. Please try again.");
      }
    } catch {
      setError("Network error. Please try again.");
    } finally {
      setPending(false);
    }
  }

  return (
    <form onSubmit={onSubmit} className="mt-8 flex flex-col gap-3 sm:flex-row" noValidate>
      <label htmlFor="host" className="sr-only">
        Domain
      </label>
      <input
        id="host"
        name="host"
        type="text"
        inputMode="url"
        autoComplete="off"
        spellCheck={false}
        maxLength={253}
        placeholder="example.com"
        value={host}
        onChange={(e) => setHost(e.target.value)}
        className="flex-1 rounded border border-slate-300 px-3 py-2"
        aria-describedby={error ? "check-error" : undefined}
      />
      <button type="submit" disabled={pending} className="rounded bg-slate-900 px-4 py-2 text-white disabled:opacity-50">
        {pending ? "Checking…" : "Check TLS"}
      </button>
      {error && (
        <p id="check-error" role="alert" data-testid="check-error" className="text-red-700 sm:basis-full">
          {error}
        </p>
      )}
    </form>
  );
}
