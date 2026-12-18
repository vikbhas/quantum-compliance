import type { Metadata } from "next";
import { ConfirmDownload } from "@/components/confirm-download";

export const metadata: Metadata = { title: "Download your TLS report | QuantumReady", robots: { index: false, follow: false } };

/** Plan §2/D3: rendering this page never changes state; the download is a POST from a click. */
export default function ReportConfirmPage() {
  return (
    <main className="mx-auto max-w-2xl px-6 py-24">
      <h1 className="text-3xl font-semibold">Your TLS report</h1>
      <div className="mt-6">
        <ConfirmDownload />
      </div>
    </main>
  );
}
