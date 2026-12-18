import Link from "next/link";
import { CheckForm } from "@/components/check-form";

const FAQ: { q: string; a: string }[] = [
  {
    q: "What does the grade mean?",
    a: "It grades the one TLS connection we negotiated with one address of your domain: protocol version, key exchange and certificate. It is not a grade of your whole server configuration.",
  },
  {
    q: "What is a post-quantum key exchange?",
    a: "A key exchange that also uses ML-KEM (for example X25519MLKEM768), so traffic recorded today cannot be decrypted later by a quantum computer. Current browsers already support it.",
  },
  {
    q: "Is my certificate quantum-safe if I get an A?",
    a: "No. Today's certificates (RSA, ECDSA) are not quantum-safe. The A means the key exchange is; certificates will follow when post-quantum certificates are available.",
  },
  {
    q: "Do you store my results?",
    a: "Results are kept for 24 hours. If you create a share link or ask for the PDF report, a snapshot of the grade is kept for 30 days. See the privacy notice for details.",
  },
];

export default function Home() {
  return (
    <main className="mx-auto max-w-2xl px-6 py-24">
      <h1 className="text-3xl font-semibold">QuantumReady</h1>
      <p className="mt-4 text-slate-600">
        Find quantum-vulnerable cryptography and turn it into an audit-ready migration plan.
      </p>
      <h2 className="mt-12 text-xl font-semibold">Free TLS check</h2>
      <p className="mt-2 text-slate-600">Does your domain already use a quantum-safe key exchange?</p>
      <CheckForm />

      <section className="mt-16 grid gap-8 sm:grid-cols-2" data-testid="scope">
        <div>
          <h2 className="text-lg font-semibold">What we check</h2>
          <ul className="mt-2 list-disc pl-5 text-slate-600">
            <li>The TLS version and cipher suite negotiated</li>
            <li>Whether the key exchange is post-quantum (ML-KEM)</li>
            <li>The certificate&apos;s key, signature, expiry and trust</li>
            <li>An A–F grade of that one connection, with reasons</li>
          </ul>
        </div>
        <div>
          <h2 className="text-lg font-semibold">What we do not do</h2>
          <ul className="mt-2 list-disc pl-5 text-slate-600">
            <li>We make one normal TLS handshake on port 443, like a browser</li>
            <li>No port scans, no other services, no login, no data sent after the handshake</li>
            <li>No cookies, no analytics, no IP addresses stored</li>
          </ul>
        </div>
      </section>

      <section className="mt-16" data-testid="faq">
        <h2 className="text-lg font-semibold">FAQ</h2>
        <dl className="mt-4 space-y-4">
          {FAQ.map((f) => (
            <div key={f.q}>
              <dt className="font-medium">{f.q}</dt>
              <dd className="mt-1 text-slate-600">{f.a}</dd>
            </div>
          ))}
        </dl>
      </section>

      <footer className="mt-16 border-t border-slate-200 pt-6 text-sm text-slate-600">
        <Link href="/privacy" className="underline">
          Privacy notice
        </Link>
      </footer>
    </main>
  );
}
