import { GradeReasonSchema, type SharedGrade } from "@quantumready/shared";
import { describe, expect, it } from "vitest";
import { renderTlsReportPdf } from "@/server/report-pdf/render";
import { pdfStreams } from "@/server/report-pdf/testing";

/**
 * Round 2 (test-engineer): L-1 claims the PDF is safe for every legal input. The unit test
 * `pdf-layout.test.ts` checks the bottom edge only with a 78-char host and a lenient floor of
 * MARGIN/2. Here: the DNS-maximum host made of WIDE glyphs ('m', 'w'), every grade reason, the
 * M-4 certificate caveat, in EN and DE. The PDF has exactly one page, so anything below the
 * bottom margin is printed into the margin, and anything below y=0 is silently lost.
 */
const MARGIN = 56;

function ys(pdf: Uint8Array): { y: number; text: string }[] {
  const out: { y: number; text: string }[] = [];
  for (const s of pdfStreams(pdf)) {
    for (const m of s.matchAll(/1 0 0 1 ([\d.-]+) ([\d.-]+) Tm\s*<([0-9A-Fa-f]*)> Tj/g)) {
      out.push({ y: Number(m[2]), text: Buffer.from(m[3]!, "hex").toString("latin1") });
    }
  }
  return out;
}

const label = (c: string, n: number) => c.repeat(n);
const WIDE_HOSTS = {
  "253 x m": `${label("m", 63)}.${label("m", 63)}.${label("m", 63)}.${label("m", 58)}.eu`,
  "253 x w": `${label("w", 63)}.${label("w", 63)}.${label("w", 63)}.${label("w", 58)}.eu`,
};

const worst = (host: string): SharedGrade => ({
  host,
  grade: "F",
  pq: false,
  tlsVersion: "1.0",
  kexGroup: "none",
  certKeyAlgorithm: "RSA",
  certQuantumVulnerable: true,
  gradeReasons: [...GradeReasonSchema.options],
  checkedAt: "2026-12-14T12:00:02.000Z",
});

describe("round 2: PDF bottom margin with worst-case legal inputs", () => {
  for (const [name, host] of Object.entries(WIDE_HOSTS)) {
    for (const locale of ["en", "de"] as const) {
      it(`${name} host, all reasons, caveat, ${locale}: every line is above the bottom margin`, async () => {
        expect(host.length).toBe(253);
        const runs = ys(await renderTlsReportPdf(worst(host), locale));
        expect(runs.length).toBeGreaterThan(20);
        const lowest = runs.reduce((a, b) => (b.y < a.y ? b : a));
        expect(lowest.y, `lowest line "${lowest.text.slice(0, 50)}"`).toBeGreaterThanOrEqual(MARGIN);
      });
    }
  }
});
