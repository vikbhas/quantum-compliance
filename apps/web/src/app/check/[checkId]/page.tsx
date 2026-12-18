import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { z } from "zod";
import { CheckResult } from "@/components/check-result";
import { emailEnabled, shareLinksEnabled } from "@/server/checker-ui/deps";

// Plan §6/I2: unlisted, unguessable result pages are never indexed or cached.
export const metadata: Metadata = { title: "TLS check result | QuantumReady", robots: { index: false, follow: false } };

export default async function CheckResultPage({ params }: { params: Promise<{ checkId: string }> }) {
  const { checkId } = await params;
  if (!z.uuid().safeParse(checkId).success) notFound();
  return (
    <main className="mx-auto max-w-2xl px-6 py-24">
      <h1 className="text-3xl font-semibold">TLS check result</h1>
      <div className="mt-6">
        <CheckResult checkId={checkId} emailEnabled={emailEnabled()} shareEnabled={shareLinksEnabled()} />
      </div>
    </main>
  );
}
