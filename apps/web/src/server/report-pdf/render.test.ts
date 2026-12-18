import fs from "node:fs";
import path from "node:path";
import { TlsCheckResponseSchema, toSharedGrade, type SharedGrade } from "@quantumready/shared";
import { afterEach, describe, expect, it, vi } from "vitest";
import { MAX_PDF_BYTES, renderTlsReportPdf } from "./render";
import { extractPdfText, pdfStreams } from "./testing";

const FIXTURES = path.resolve(__dirname, "../../../test-fixtures/checker-ui");
function fixture(name: string): SharedGrade {
  const r = TlsCheckResponseSchema.parse(JSON.parse(fs.readFileSync(path.join(FIXTURES, name), "utf8")));
  const g = toSharedGrade(r);
  if (!g) throw new Error("ungraded fixture");
  return g;
}
const golden = (locale: string, grade = "") =>
  fs.readFileSync(path.join(FIXTURES, `pdf-golden${grade ? `-${grade}` : ""}.${locale}.txt`), "utf8").trimEnd();

afterEach(() => vi.unstubAllGlobals());

describe("renderTlsReportPdf (plan §4, T3)", () => {
  it.each(["en", "de"] as const)("%s: text equals the golden file", async (locale) => {
    const pdf = await renderTlsReportPdf(fixture("grade-b.json"), locale);
    expect(Buffer.from(pdf.subarray(0, 5)).toString("latin1")).toBe("%PDF-");
    expect(extractPdfText(pdf)).toBe(golden(locale));
  });

  it.each(["en", "de"] as const)("M-4 (DA-1) %s: the grade-A golden carries the certificate caveat and remediation", async (locale) => {
    const g = fixture("grade-a.json");
    expect(g).toMatchObject({ grade: "A", certKeyAlgorithm: "ECDSA", certQuantumVulnerable: true });
    const text = extractPdfText(await renderTlsReportPdf(g, locale));
    expect(text).toBe(golden(locale, "a"));
    expect(text).toContain(locale === "en" ? "Certificate: not quantum-safe (ECDSA)" : "Zertifikat: nicht quantensicher (ECDSA)");
    expect(text.replace(/\n/g, " ")).toContain(locale === "en" ? "Track PQ certificate support (ML-DSA)" : "Unterstützung für PQ-Zertifikate (ML-DSA)");
  });

  it("M-4 negative: no caveat when the certificate key is ML-DSA or not observed", async () => {
    for (const certKeyAlgorithm of ["ML-DSA", null] as const) {
      const g: SharedGrade = { ...fixture("grade-a.json"), certKeyAlgorithm, certQuantumVulnerable: false };
      for (const locale of ["en", "de"] as const) {
        const text = extractPdfText(await renderTlsReportPdf(g, locale));
        expect(text).not.toMatch(/not quantum-safe \(|nicht quantensicher \(/);
        expect(text).not.toContain("ML-DSA) in the WebPKI");
      }
    }
  });

  it.each(["en", "de"] as const)("F-9 (DA-checker-ui-r2-6) %s positive: an unknown or unobserved certificate key shows 'quantum safety not determined'", async (locale) => {
    const line = locale === "en" ? "Certificate: quantum safety not determined" : "Zertifikat: Quantensicherheit nicht bestimmt";
    const unknown = fixture("grade-a-cert-unknown.json");
    expect(unknown).toMatchObject({ certKeyAlgorithm: "unknown", certQuantumVulnerable: false });
    for (const g of [unknown, { ...fixture("grade-a.json"), certKeyAlgorithm: null, certQuantumVulnerable: false }]) {
      const text = extractPdfText(await renderTlsReportPdf(g, locale));
      expect(text).toContain(line);
      expect(text).not.toMatch(/not quantum-safe \(|nicht quantensicher \(/);
    }
  });

  it.each(["en", "de"] as const)("F-9 %s negative: ML-DSA shows no caveat; ECDSA shows the not-quantum-safe caveat, not 'not determined'", async (locale) => {
    const mldsa = extractPdfText(await renderTlsReportPdf(fixture("grade-a-cert-mldsa.json"), locale));
    expect(mldsa).not.toMatch(/not determined|nicht bestimmt|not quantum-safe|nicht quantensicher \(/);
    const ecdsa = extractPdfText(await renderTlsReportPdf(fixture("grade-a.json"), locale));
    expect(ecdsa).not.toMatch(/not determined|nicht bestimmt/);
  });

  it("F-4 (DA-checker-ui-r2-4): no PDF with a quantum-vulnerable certificate says 'No issues' / 'keine Mängel'", async () => {
    for (const name of ["grade-a.json", "grade-b.json", "grade-f.json", "grade-a-cert-unknown.json"]) {
      for (const certKeyAlgorithm of ["RSA", "ECDSA", "Ed25519"] as const) {
        const g: SharedGrade = { ...fixture(name), certKeyAlgorithm, certQuantumVulnerable: true, gradeReasons: [] };
        for (const locale of ["en", "de"] as const) {
          const text = extractPdfText(await renderTlsReportPdf(g, locale));
          expect(text, `${name} ${certKeyAlgorithm} ${locale}`).not.toMatch(/no issues|keine Mängel/i);
        }
      }
    }
    expect(extractPdfText(await renderTlsReportPdf(fixture("grade-a.json"), "en"))).toContain("Nothing on this connection lowered the grade.");
    expect(extractPdfText(await renderTlsReportPdf(fixture("grade-a.json"), "de"))).toContain("Auf dieser Verbindung hat nichts die Note gesenkt.");
  });

  it("has fixed metadata and no clock read (same text and dates for the same snapshot)", async () => {
    const a = await renderTlsReportPdf(fixture("grade-a.json"), "en");
    const b = await renderTlsReportPdf(fixture("grade-a.json"), "en");
    expect(extractPdfText(a)).toBe(extractPdfText(b));
    const meta = Buffer.from(a).toString("latin1");
    expect(meta).toContain("/CreationDate (D:20261214120002Z)");
    expect(meta).toContain("/ModDate (D:20261214120002Z)");
    expect(meta).not.toMatch(/\/Keywords|\/Subject/);
  });

  it.each(["grade-a.json", "grade-b.json", "grade-f.json"])("%s: no active content, size <= 200 KiB", async (name) => {
    for (const locale of ["en", "de"] as const) {
      const pdf = await renderTlsReportPdf(fixture(name), locale);
      expect(pdf.byteLength).toBeLessThanOrEqual(MAX_PDF_BYTES);
      const all = [Buffer.from(pdf).toString("latin1"), ...pdfStreams(pdf)].join("\n");
      for (const name of ["/JavaScript", "/JS", "/URI", "/Launch", "/OpenAction", "/AA", "/EmbeddedFile", "/Annots", "/AcroForm", "/SubmitForm", "/GoToR", "/XFA"]) {
        expect(all, name).not.toMatch(new RegExp(`${name}\\b`));
      }
    }
  });

  it("makes no network call", async () => {
    const fetchSpy = vi.fn(() => {
      throw new Error("network forbidden in PDF rendering");
    });
    vi.stubGlobal("fetch", fetchSpy);
    await renderTlsReportPdf(fixture("grade-f.json"), "de");
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("states the scope (DA-4) and the checked-at date", async () => {
    const text = extractPdfText(await renderTlsReportPdf(fixture("grade-a.json"), "en"));
    expect(text).toContain("pq.example.com");
    expect(text).toContain("2026-12-14 12:00 UTC");
    expect(text).toMatch(/one connection/);
    expect(text).toMatch(/not a grade of the server's whole configuration/);
  });

  it("a graded failure without TLS facts says 'not observed'", async () => {
    const g: SharedGrade = { ...fixture("grade-f.json"), tlsVersion: null, kexGroup: null, certKeyAlgorithm: null, certQuantumVulnerable: false, pq: false };
    const text = extractPdfText(await renderTlsReportPdf(g, "en"));
    expect(text).toContain("TLS version: not observed");
    const de = extractPdfText(await renderTlsReportPdf(g, "de"));
    expect(de).toContain("TLS-Version: nicht beobachtet");
  });

  it("T2: refuses a snapshot with free text (host must be LDH)", async () => {
    await expect(renderTlsReportPdf({ ...fixture("grade-a.json"), host: "<script>" }, "en")).rejects.toThrow();
    await expect(renderTlsReportPdf(fixture("grade-a.json"), "fr" as never)).rejects.toThrow();
  });
});
