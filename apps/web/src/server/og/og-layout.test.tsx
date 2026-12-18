import { inflateSync } from "node:zlib";
import type { SharedGrade } from "@quantumready/shared";
import { beforeAll, describe, expect, it } from "vitest";
import { OG_SIZE, loadOgFont, renderShareOgImage } from "./share-image";

/**
 * OG image (plan §2): "1200x630 PNG: host + grade + PQ yes/no". The host is drawn at 56 px in
 * one flex row with no wrapping or shrinking. These tests decode the PNG and look for host
 * glyph pixels in the 72 px right padding (x >= 1128): ink there means the text overflowed
 * the layout and is clipped at the image edge.
 */
function decodePng(buf: Buffer): { w: number; h: number; px: (x: number, y: number) => [number, number, number] } {
  const w = buf.readUInt32BE(16);
  const h = buf.readUInt32BE(20);
  const colorType = buf[25]!;
  const bpp = colorType === 6 ? 4 : colorType === 2 ? 3 : (() => { throw new Error(`color type ${colorType}`); })();
  const idat: Buffer[] = [];
  for (let off = 8; off < buf.length; ) {
    const len = buf.readUInt32BE(off);
    const type = buf.toString("latin1", off + 4, off + 8);
    if (type === "IDAT") idat.push(buf.subarray(off + 8, off + 8 + len));
    off += 12 + len;
  }
  const raw = inflateSync(Buffer.concat(idat));
  const stride = w * bpp;
  const out = Buffer.alloc(h * stride);
  for (let y = 0; y < h; y++) {
    const f = raw[y * (stride + 1)]!;
    for (let x = 0; x < stride; x++) {
      const cur = raw[y * (stride + 1) + 1 + x]!;
      const a = x >= bpp ? out[y * stride + x - bpp]! : 0;
      const b = y > 0 ? out[(y - 1) * stride + x]! : 0;
      const c = x >= bpp && y > 0 ? out[(y - 1) * stride + x - bpp]! : 0;
      let v = cur;
      if (f === 1) v = cur + a;
      else if (f === 2) v = cur + b;
      else if (f === 3) v = cur + ((a + b) >> 1);
      else if (f === 4) {
        const p = a + b - c;
        const pa = Math.abs(p - a), pb = Math.abs(p - b), pc = Math.abs(p - c);
        v = cur + (pa <= pb && pa <= pc ? a : pb <= pc ? b : c);
      }
      out[y * stride + x] = v & 255;
    }
  }
  return { w, h, px: (x, y) => [out[y * stride + x * bpp]!, out[y * stride + x * bpp + 1]!, out[y * stride + x * bpp + 2]!] };
}

const BG: [number, number, number] = [0x0f, 0x17, 0x2a];
const isInk = (p: [number, number, number]) => Math.abs(p[0] - BG[0]) + Math.abs(p[1] - BG[1]) + Math.abs(p[2] - BG[2]) > 60;

async function inkInRightPadding(host: string): Promise<number> {
  const g: SharedGrade = {
    host,
    grade: "B",
    pq: false,
    tlsVersion: "1.3",
    kexGroup: "X25519",
    certKeyAlgorithm: "RSA",
    certQuantumVulnerable: true,
    gradeReasons: ["classical_kex"],
    checkedAt: "2026-12-14T12:00:02.000Z",
  };
  const png = Buffer.from(await renderShareOgImage(g, font).arrayBuffer());
  const img = decodePng(png);
  expect([img.w, img.h]).toEqual([OG_SIZE.width, OG_SIZE.height]);
  let ink = 0;
  for (let y = 0; y < img.h; y++) for (let x = img.w - 72; x < img.w; x++) if (isInk(img.px(x, y))) ink++;
  // L-1: nothing may be pushed into the bottom padding either (long hosts wrap onto more lines).
  for (let y = img.h - 40; y < img.h; y++) for (let x = 0; x < img.w; x++) if (isInk(img.px(x, y))) ink++;
  return ink;
}

let font: ArrayBuffer;
beforeAll(async () => {
  font = await loadOgFont();
});

describe("OG image layout", () => {
  it("control: a short host leaves the right padding empty", async () => {
    expect(await inkInRightPadding("pq.example.com")).toBe(0);
  });

  it.each([
    "kundenportal.example-versicherung.de", // 36 chars, ordinary corporate host
    "login.mitarbeiterportal.stadtwerke-musterstadt.de", // 50 chars
    `${"a".repeat(63)}.example-bank.eu`,
    `${"a".repeat(63)}.${"b".repeat(63)}.${"c".repeat(63)}.${"d".repeat(57)}.eu`, // 253 chars, the DNS maximum
  ])("TE-checker-ui-5: host %s is not clipped at the image edge", async (host) => {
    expect(await inkInRightPadding(host)).toBe(0);
  });
});
