import { GradeReasonSchema, type SharedGrade } from "@quantumready/shared";
import { PDFDocument, StandardFonts, type PDFFont } from "pdf-lib";
import { beforeAll, describe, expect, it } from "vitest";
import { MAX_PDF_BYTES, hardBreak, renderTlsReportPdf, wrap } from "./render";
import { pdfStreams } from "./testing";

/**
 * L-1 (TE-checker-ui-5): the PDF is the deliverable of the email gate. These tests draw the worst
 * legal inputs and check that every text run stays inside the A4 page and inside the margins.
 */
const PAGE_W = 595.28;
const MARGIN = 56;

interface Run {
  x: number;
  y: number;
  size: number;
  bold: boolean;
  text: string;
}

function runs(pdf: Uint8Array): Run[] {
  const out: Run[] = [];
  for (const s of pdfStreams(pdf)) {
    const re = /\/(Helvetica(?:-Bold)?)-\d+ ([\d.]+) Tf[\s\S]*?1 0 0 1 ([\d.-]+) ([\d.-]+) Tm\s*<([0-9A-Fa-f]*)> Tj/g;
    for (const m of s.matchAll(re)) {
      out.push({ bold: m[1] === "Helvetica-Bold", size: Number(m[2]), x: Number(m[3]), y: Number(m[4]), text: Buffer.from(m[5]!, "hex").toString("latin1") });
    }
  }
  return out;
}

let regular: PDFFont;
let bold: PDFFont;
beforeAll(async () => {
  const doc = await PDFDocument.create();
  regular = await doc.embedFont(StandardFonts.Helvetica);
  bold = await doc.embedFont(StandardFonts.HelveticaBold);
});

const base: SharedGrade = {
  host: "pq.example.com",
  grade: "F",
  pq: false,
  tlsVersion: "1.2",
  kexGroup: "none",
  certKeyAlgorithm: "RSA",
  certQuantumVulnerable: true,
  gradeReasons: [],
  checkedAt: "2026-12-14T12:00:02.000Z",
};

// Real-world style long hosts (all valid LDH names, <= 253 chars).
const LONG_HOSTS = [
  // 78 chars: a regional customer-portal host name
  "kundenportal-authentifizierung.produktion.eu-central-1.example-versicherung.de",
  // 63-char label (the DNS maximum) + domain
  `${"a".repeat(63)}.example-bank.eu`,
  // 253 chars: the DNS maximum
  `${"a".repeat(63)}.${"b".repeat(63)}.${"c".repeat(63)}.${"d".repeat(57)}.eu`,
];

describe("PDF layout with worst-case legal inputs", () => {
  it.each(LONG_HOSTS)("TE-checker-ui-5: the host line fits the page width: %s", async (host) => {
    expect(host.length).toBeLessThanOrEqual(253);
    for (const locale of ["en", "de"] as const) {
      const pdf = await renderTlsReportPdf({ ...base, host }, locale);
      const hostRuns = runs(pdf).filter((r) => r.text.includes(host.slice(0, 20)));
      expect(hostRuns.length, "host is drawn").toBeGreaterThan(0);
      for (const r of hostRuns) {
        const right = r.x + (r.bold ? bold : regular).widthOfTextAtSize(r.text, r.size);
        expect(right, `${locale}: right edge of "${r.text.slice(0, 30)}..."`).toBeLessThanOrEqual(PAGE_W - MARGIN);
      }
    }
  });

  it("all 12 grade reasons + longest host: every line stays on the page (no second page exists)", async () => {
    for (const locale of ["en", "de"] as const) {
      const pdf = await renderTlsReportPdf({ ...base, host: LONG_HOSTS[0]!, gradeReasons: [...GradeReasonSchema.options] }, locale);
      expect(pdf.byteLength).toBeLessThanOrEqual(MAX_PDF_BYTES);
      const all = runs(pdf);
      expect(all.length).toBeGreaterThan(15);
      for (const r of all) expect(r.y, `${locale}: "${r.text.slice(0, 40)}" y`).toBeGreaterThanOrEqual(MARGIN / 2);
    }
  });

  it("non-host lines (copy) never exceed the right margin in EN/DE with all reasons", async () => {
    for (const locale of ["en", "de"] as const) {
      const pdf = await renderTlsReportPdf({ ...base, gradeReasons: [...GradeReasonSchema.options] }, locale);
      for (const r of runs(pdf)) {
        const right = r.x + (r.bold ? bold : regular).widthOfTextAtSize(r.text, r.size);
        expect(right, `${locale}: "${r.text.slice(0, 40)}"`).toBeLessThanOrEqual(PAGE_W - MARGIN + 0.01);
      }
    }
  });
});

describe("L-1: hard breaks prefer '.' and '-'", () => {
  it("breaks after the last '.' or '-' that fits, else mid-word; short words are untouched", () => {
    const w = regular.widthOfTextAtSize("kundenportal-authentifizierung.", 11);
    expect(hardBreak("kundenportal-authentifizierung.produktion.eu", regular, 11, w + 1)).toEqual(["kundenportal-authentifizierung.", "produktion.eu"]);
    expect(hardBreak("a".repeat(200), regular, 11, 100).every((p) => regular.widthOfTextAtSize(p, 11) <= 100)).toBe(true);
    expect(hardBreak("a".repeat(200), regular, 11, 100).join("")).toBe("a".repeat(200));
    expect(hardBreak("short", regular, 11, 100)).toEqual(["short"]);
    expect(wrap("Domain: " + "b".repeat(120), regular, 11, 200).every((l) => regular.widthOfTextAtSize(l, 11) <= 200)).toBe(true);
  });
});
