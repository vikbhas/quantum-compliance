import { inflateSync } from "node:zlib";

/**
 * Test helper (unit and e2e): extracts the text drawn by render.ts. pdf-lib writes each line
 * as one `<hex> Tj` in a Flate content stream, WinAnsi-encoded. Not a general PDF parser.
 * Excluded from coverage.
 */
export function pdfStreams(pdf: Uint8Array): string[] {
  const raw = Buffer.from(pdf).toString("latin1");
  const out: string[] = [];
  const re = /stream\r?\n/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(raw))) {
    const start = m.index + m[0].length;
    const end = raw.indexOf("endstream", start);
    if (end < 0) break;
    const bytes = Buffer.from(raw.slice(start, end), "latin1");
    try {
      out.push(inflateSync(bytes).toString("latin1"));
    } catch {
      out.push(bytes.toString("latin1"));
    }
    re.lastIndex = end;
  }
  return out;
}

export function extractPdfText(pdf: Uint8Array): string {
  const lines: string[] = [];
  for (const s of pdfStreams(pdf)) {
    for (const t of s.matchAll(/<([0-9A-Fa-f]*)>\s*Tj/g)) {
      lines.push(Buffer.from(t[1] ?? "", "hex").toString("latin1"));
    }
  }
  return lines.join("\n");
}
