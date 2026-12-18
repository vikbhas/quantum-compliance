import { LocaleSchema, SharedGradeSchema, certQuantumStatus, type Locale, type SharedGrade } from "@quantumready/shared";
import { PDFDocument, PDFName, StandardFonts, rgb, type PDFFont, type PDFPage } from "pdf-lib";
import { PDF_COPY } from "./copy";

/**
 * The TLS report PDF (plan §4, T3). pdf-lib drawing API only: no HTML, no template engine,
 * no headless browser, no network, no JavaScript, links, annotations, actions, attachments or
 * forms. Text is enum-mapped copy plus the LDH host, in standard Helvetica (WinAnsi). Metadata
 * is fixed and its dates come from the snapshot (no clock read).
 */

export const MAX_PDF_BYTES = 200 * 1024;

const PAGE_W = 595.28; // A4
const PAGE_H = 841.89;
const MARGIN = 56;
const TEXT_W = PAGE_W - 2 * MARGIN;

function formatUtc(iso: string): string {
  return `${iso.slice(0, 10)} ${iso.slice(11, 16)} UTC`;
}

/**
 * L-1 (TE-checker-ui-5): splits one word that is wider than the line into pieces that fit,
 * breaking after the last "." or "-" that fits, else at the last character that fits.
 */
export function hardBreak(word: string, font: PDFFont, size: number, width: number): string[] {
  const pieces: string[] = [];
  let rest = word;
  while (rest.length > 1 && font.widthOfTextAtSize(rest, size) > width) {
    let n = rest.length - 1;
    while (n > 1 && font.widthOfTextAtSize(rest.slice(0, n), size) > width) n--;
    const prefix = rest.slice(0, n);
    const cut = Math.max(prefix.lastIndexOf("."), prefix.lastIndexOf("-"));
    const at = cut > 0 ? cut + 1 : n;
    pieces.push(rest.slice(0, at));
    rest = rest.slice(at);
  }
  pieces.push(rest);
  return pieces;
}

/** Greedy word wrap by measured width; words wider than a line are hard-broken. */
export function wrap(text: string, font: PDFFont, size: number, width: number): string[] {
  const lines: string[] = [];
  let line = "";
  for (const word of text.split(" ")) {
    const next = line ? `${line} ${word}` : word;
    if (font.widthOfTextAtSize(next, size) <= width) {
      line = next;
      continue;
    }
    if (line) lines.push(line);
    const pieces = hardBreak(word, font, size, width);
    lines.push(...pieces.slice(0, -1));
    line = pieces.at(-1)!;
  }
  if (line) lines.push(line);
  return lines;
}

class Writer {
  private y = PAGE_H - MARGIN;
  constructor(
    private readonly page: PDFPage,
    private readonly font: PDFFont,
    private readonly bold: PDFFont,
  ) {}

  text(s: string, opts: { size?: number; bold?: boolean; gap?: number; indent?: number } = {}) {
    const size = opts.size ?? 11;
    const font = opts.bold ? this.bold : this.font;
    const indent = opts.indent ?? 0;
    for (const line of wrap(s, font, size, TEXT_W - indent)) {
      this.page.drawText(line, { x: MARGIN + indent, y: this.y, size, font, color: rgb(0.06, 0.09, 0.16) });
      this.y -= size * 1.4;
    }
    this.y -= opts.gap ?? 0;
  }
}

export async function renderTlsReportPdf(snapshot: SharedGrade, locale: Locale): Promise<Uint8Array> {
  const g = SharedGradeSchema.parse(snapshot);
  const c = PDF_COPY[LocaleSchema.parse(locale)];
  const date = new Date(g.checkedAt);

  const doc = await PDFDocument.create({ updateMetadata: false });
  doc.setTitle(c.title);
  doc.setAuthor("QuantumReady");
  doc.setCreator("QuantumReady");
  doc.setProducer("QuantumReady");
  doc.setLanguage(locale === "de" ? "de-DE" : "en-GB");
  doc.setCreationDate(date);
  doc.setModificationDate(date);

  const font = await doc.embedFont(StandardFonts.Helvetica);
  const bold = await doc.embedFont(StandardFonts.HelveticaBold);
  const page = doc.addPage([PAGE_W, PAGE_H]);
  const w = new Writer(page, font, bold);
  const fact = (v: string | null) => v ?? c.notObserved;

  w.text(c.title, { size: 20, bold: true, gap: 10 });
  w.text(`${c.domain}: ${g.host}`, { size: 13, bold: true, gap: 6 });
  w.text(`${c.gradeLabel}: ${g.grade}`, { size: 16, bold: true, gap: 6 });
  w.text(`${c.pq}: ${g.pq ? c.yes : c.no}`);
  w.text(`${c.tlsVersion}: ${fact(g.tlsVersion)}`);
  w.text(`${c.kexGroup}: ${fact(g.kexGroup === "none" ? "RSA" : g.kexGroup)}`);
  w.text(`${c.certKey}: ${fact(g.certKeyAlgorithm)}`);
  // M-4 (DA-1): an A can still have a quantum-vulnerable certificate; never leave that out.
  if (g.certQuantumVulnerable && g.certKeyAlgorithm) {
    w.text(c.certCaveat(g.certKeyAlgorithm), { bold: true });
    w.text(c.certRemediation, { size: 10, indent: 8 });
  } else if (certQuantumStatus(g.certKeyAlgorithm) === "undetermined") {
    // F-9 (DA-checker-ui-r2-6): fails closed; only a known PQ certificate algorithm has no caveat.
    w.text(c.certUndetermined, { bold: true });
  }
  w.text(`${c.checkedAt}: ${formatUtc(g.checkedAt)}`, { gap: 10 });
  w.text(c.reasons, { size: 13, bold: true, gap: 2 });
  if (g.gradeReasons.length === 0) w.text(c.noReasons);
  for (const r of g.gradeReasons) w.text(`- ${c.reasonText[r]}`, { indent: 8 });
  w.text("", { gap: 6 });
  w.text(c.scope, { size: 10, gap: 10 });
  w.text(c.footer, { size: 9 });

  // pdf-lib adds an empty /Annots array to every page; the report has no annotations at all.
  page.node.delete(PDFName.of("Annots"));
  // No object streams: every dictionary stays in plain text, so the forbidden-name test sees it.
  const bytes = await doc.save({ useObjectStreams: false });
  if (bytes.byteLength > MAX_PDF_BYTES) throw new Error("report-pdf: output exceeds the size cap");
  return bytes;
}
