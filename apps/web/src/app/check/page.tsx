import type { Metadata } from "next";
import { CheckForm } from "@/components/check-form";

export const metadata: Metadata = { title: "Free TLS check | QuantumReady" };

export default function CheckPage() {
  return (
    <main className="mx-auto max-w-2xl px-6 py-24">
      <h1 className="text-3xl font-semibold">Free quantum-readiness TLS check</h1>
      <p className="mt-4 text-slate-600">
        One normal TLS handshake on port 443, like a browser. We show the TLS version, the key exchange
        (whether it is post-quantum, e.g. X25519MLKEM768), the certificate and an A–F grade of that one
        negotiated connection.
      </p>
      <CheckForm />
    </main>
  );
}
