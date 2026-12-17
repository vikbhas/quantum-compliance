import type { Metadata } from "next";
import { connection } from "next/server";
import type { ReactNode } from "react";
import "./globals.css";

export const metadata: Metadata = {
  title: "QuantumReady",
  description: "Find quantum-vulnerable cryptography and plan your migration.",
};

// Every page is rendered per request so it receives the per-request CSP nonce (SEC-scaffold-3).
export default async function RootLayout({ children }: { children: ReactNode }) {
  await connection();
  return (
    <html lang="en">
      <body className="min-h-screen bg-white text-slate-900 antialiased">{children}</body>
    </html>
  );
}
