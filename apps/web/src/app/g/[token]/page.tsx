import type { Metadata } from "next";
import Link from "next/link";
import { notFound } from "next/navigation";
import { CERT_QUANTUM_REMEDIATION, CERT_UNDETERMINED_EN, certQuantumStatus } from "@quantumready/shared";
import { GRADE_LABEL, REASONS, scopeNote } from "@/lib/check-copy";
import { lookupShare } from "./lookup";

// Plan §2: shared grades are unlisted capabilities. Never indexed; no-store and no-referrer
// headers are set in next.config.ts for /g/*.
export const metadata: Metadata = {
  title: "Shared TLS grade | QuantumReady",
  robots: { index: false, follow: false },
};

export default async function SharedGradePage({ params }: { params: Promise<{ token: string }> }) {
  const { token } = await params;
  const found = await lookupShare(token);
  if (found.kind === "not_found") notFound();
  if (found.kind !== "ok") {
    return (
      <main className="mx-auto max-w-2xl px-6 py-24">
        <h1 className="text-3xl font-semibold">Shared TLS grade</h1>
        <p className="mt-6" data-testid="share-status">
          {found.kind === "rate_limited" ? "Too many requests. Please try again in a minute." : "This page is temporarily unavailable."}
        </p>
      </main>
    );
  }
  const g = found.grade;
  return (
    <main className="mx-auto max-w-2xl px-6 py-24">
      <h1 className="text-3xl font-semibold">Shared TLS grade</h1>
      <h2 className="mt-6 text-xl font-semibold" data-testid="shared-host">
        {g.host}
      </h2>
      <p className="mt-4 text-sm text-slate-600">{GRADE_LABEL}</p>
      <p className="mt-1 text-6xl font-bold" data-testid="shared-grade">
        {g.grade}
      </p>
      <dl className="mt-6 grid grid-cols-2 gap-x-6 gap-y-2 text-sm">
        <dt>Post-quantum key exchange</dt>
        <dd data-testid="shared-pq">{g.pq ? "yes" : "no"}</dd>
        <dt>TLS version</dt>
        <dd>{g.tlsVersion ?? "not observed"}</dd>
        <dt>Key exchange</dt>
        <dd>{g.kexGroup === "none" ? "RSA key transport" : (g.kexGroup ?? "not observed")}</dd>
        <dt>Certificate key</dt>
        <dd>{g.certKeyAlgorithm ?? "not observed"}</dd>
        <dt>Checked at</dt>
        <dd data-testid="shared-checked-at">{`${g.checkedAt.slice(0, 10)} ${g.checkedAt.slice(11, 16)} UTC`}</dd>
      </dl>
      {g.certQuantumVulnerable && g.certKeyAlgorithm && (
        <div className="mt-6 rounded border border-amber-300 bg-amber-50 p-4" data-testid="shared-cert-caveat">
          <p className="font-semibold">{`Certificate: not quantum-safe (${g.certKeyAlgorithm})`}</p>
          <p className="mt-1 text-sm text-slate-700">{CERT_QUANTUM_REMEDIATION}</p>
        </div>
      )}
      {/* F-9 (DA-checker-ui-r2-6): fails closed for an unknown or unobserved certificate key. */}
      {!g.certQuantumVulnerable && certQuantumStatus(g.certKeyAlgorithm) === "undetermined" && (
        <div className="mt-6 rounded border border-amber-300 bg-amber-50 p-4" data-testid="shared-cert-caveat">
          <p className="font-semibold">{CERT_UNDETERMINED_EN}</p>
        </div>
      )}
      {g.gradeReasons.length > 0 && (
        <ul className="mt-6 list-disc pl-6">
          {g.gradeReasons.map((r) => (
            <li key={r}>{REASONS[r]}</li>
          ))}
        </ul>
      )}
      <p className="mt-6 text-sm text-slate-600" data-testid="scope-note">
        {scopeNote(undefined)} This is a snapshot from the date above; the server may have changed since.
      </p>
      <p className="mt-10">
        <Link href="/" className="rounded bg-slate-900 px-4 py-2 text-white">
          Check your own domain
        </Link>
      </p>
    </main>
  );
}
