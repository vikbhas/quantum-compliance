import type { Metadata } from "next";
import { loadEnv } from "@/lib/env";

export const metadata: Metadata = { title: "Privacy notice | QuantumReady" };
// F-1(b): the contact comes from the runtime env (PRIVACY_CONTACT_EMAIL), not from the build.
export const dynamic = "force-dynamic";

/**
 * Privacy notice for module 1 (checker-ui plan §2/§3). DRAFT: needs legal review before
 * launch (ADR 0003). The retention table mirrors db/migrations and docs/adr/0003-checker-ui.md.
 */
const RETENTION: [string, string, string][] = [
  ["TLS check result (domain, TLS facts, grade)", "Free check", "24 hours"],
  ["Snapshot of a graded result (shared or reported)", "Share link, PDF report", "30 days"],
  ["Share link (stored only as a one-way hash)", "Share link", "Until the snapshot expires (30 days at most)"],
  ["Your email address for a PDF request", "PDF report (Art. 6(1)(b) GDPR)", "Used only to send one email; not stored"],
  [
    "PDF request (language, notice version, a one-way hash of the confirmation code, a pseudonymous code derived from the address)",
    "PDF report (Art. 6(1)(b) GDPR)",
    "48 hours if not confirmed; 7 days after confirmation",
  ],
  [
    "Pseudonymous rate-limit keys (keyed hashes, never your IP address or email address)",
    "Abuse prevention (Art. 6(1)(f) GDPR)",
    "Up to 24 hours; per-recipient email counter 7 days after each email",
  ],
  ["Server logs (no IP address, no email address, no tokens)", "Operations and security", "14 days"],
];

export default function PrivacyPage() {
  // Required and validated in production (env.ts, F-1(b)); only a dev/test build can lack it.
  const contact = loadEnv().PRIVACY_CONTACT_EMAIL;
  return (
    <main className="mx-auto max-w-2xl px-6 py-24">
      <h1 className="text-3xl font-semibold">Privacy notice</h1>
      <p className="mt-2 text-sm text-amber-700">Draft: this notice is pending legal review.</p>

      <h2 className="mt-10 text-xl font-semibold">Free TLS check</h2>
      <p className="mt-2 text-slate-600">
        When you check a domain, our server makes one normal TLS connection to port 443 of that domain and records only
        technical facts about it (TLS version, key exchange, certificate algorithm, validity). We do not store your IP address,
        your browser&apos;s user agent or a referrer, and we set no cookies and use no analytics. Rate limits use a keyed hash of
        your network address that changes every day.
      </p>

      <h2 className="mt-8 text-xl font-semibold">Share links</h2>
      <p className="mt-2 text-slate-600">
        A share link is created only when you click &quot;Create share link&quot;. It shows a snapshot of the grade (domain,
        grade, TLS facts and the date of the check) to anyone who has the link, and nothing about you. Search engines are asked
        not to index it. It expires after 30 days.
      </p>

      <h2 className="mt-8 text-xl font-semibold">PDF report by email</h2>
      <p className="mt-2 text-slate-600">
        If you ask for the PDF report, we send one email with a confirmation link to the address you enter. The email contains
        no domain name or other content you typed. The report is downloaded only after you open the link and click the button
        (double opt-in). We use your address only to send this one email and do not store it. To stop anyone from emailing one
        address too often, we keep a pseudonymous code derived from the address with a secret key (it cannot be turned back into
        the address without that key) for up to 8 days. We do not send newsletters or marketing emails.
      </p>

      <h2 className="mt-8 text-xl font-semibold">Retention</h2>
      <table className="mt-4 w-full text-left text-sm" data-testid="retention-table">
        <thead>
          <tr className="border-b border-slate-300">
            <th className="py-2 pr-4">Data</th>
            <th className="py-2 pr-4">Purpose</th>
            <th className="py-2">Kept for</th>
          </tr>
        </thead>
        <tbody>
          {RETENTION.map(([data, purpose, kept]) => (
            <tr key={data} className="border-b border-slate-200 align-top">
              <td className="py-2 pr-4">{data}</td>
              <td className="py-2 pr-4">{purpose}</td>
              <td className="py-2">{kept}</td>
            </tr>
          ))}
        </tbody>
      </table>

      <h2 className="mt-8 text-xl font-semibold">Where your data is stored</h2>
      <p className="mt-2 text-slate-600">
        In the European Union (database and cache in an EU region). Requests to delete data about a domain or an email address
        (Art. 17 GDPR) can be sent to the operator; we delete matching records without delay.
      </p>

      <h2 className="mt-8 text-xl font-semibold">Contact and takedown requests</h2>
      <p className="mt-2 text-slate-600" data-testid="privacy-contact">
        Privacy questions, Art. 17 requests and requests from domain owners to remove a shared grade of their domain:{" "}
        <span data-testid="privacy-contact-email">{contact ?? "not configured (development build; set PRIVACY_CONTACT_EMAIL)"}</span>
      </p>
    </main>
  );
}
