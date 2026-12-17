import { CheckForm } from "@/components/check-form";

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
    </main>
  );
}
