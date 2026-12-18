import type { Metadata } from "next";
import { connection } from "next/server";
import type { ReactNode } from "react";
import { loadEnv } from "@/lib/env";
import "./globals.css";

/** metadataBase is APP_ORIGIN, so og:image and other absolute URLs never come from a request header (T6). */
export function generateMetadata(): Metadata {
  return {
    metadataBase: new URL(loadEnv().APP_ORIGIN),
    title: "QuantumReady",
    description: "Find quantum-vulnerable cryptography and plan your migration.",
  };
}

// Every page is rendered per request so it receives the per-request CSP nonce (SEC-scaffold-3).
export default async function RootLayout({ children }: { children: ReactNode }) {
  await connection();
  return (
    <html lang="en">
      <body className="min-h-screen bg-white text-slate-900 antialiased">{children}</body>
    </html>
  );
}
