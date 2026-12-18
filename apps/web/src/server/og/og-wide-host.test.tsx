import { inflateSync } from "node:zlib";
import type { SharedGrade } from "@quantumready/shared";
import { beforeAll, describe, expect, it } from "vitest";
import { OG_SIZE, loadOgFont, renderShareOgImage } from "@/server/og/share-image";

/**
 * Round 2 (test-engineer): L-1 for the OG image was tested with 'a'..'d' hosts. Here the
 * DNS-maximum host is made of the widest glyphs ('m', 'w'), with the M-4 caveat line present,
 * and the whole 72 px padding (all four sides) must stay free of ink.
 */
function decodePng(buf: Buffer) {
  const w = buf.readUInt32BE(16);
  const h = buf.readUInt32BE(20);
  const bpp = buf[25] === 6 ? 4 : 3;
  const idat: Buffer[] = [];
  for (let off = 8; off < buf.length; ) {
    const len = buf.readUInt32BE(off);
    if (buf.toString("latin1", off + 4, off + 8) === "IDAT") idat.push(buf.subarray(off + 8, off + 8 + len));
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
  return { w, h, px: (x: number, y: number) => [out[y * stride + x * bpp]!, out[y * stride + x * bpp + 1]!, out[y * stride + x * bpp + 2]!] };
}
const BG = [0x0f, 0x17, 0x2a];
const isInk = (p: number[]) => Math.abs(p[0]! - BG[0]!) + Math.abs(p[1]! - BG[1]!) + Math.abs(p[2]! - BG[2]!) > 60;

let font: ArrayBuffer;
beforeAll(async () => {
  font = await loadOgFont();
});

const label = (c: string, n: number) => c.repeat(n);
const HOSTS = {
  "253 x m": `${label("m", 63)}.${label("m", 63)}.${label("m", 63)}.${label("m", 58)}.eu`,
  "253 x w": `${label("w", 63)}.${label("w", 63)}.${label("w", 63)}.${label("w", 58)}.eu`,
  "91 x W-ish (just above the 90-char size step)": `${label("w", 63)}.${label("w", 24)}.eu`,
};

describe("round 2: OG image padding with wide-glyph hosts", () => {
  for (const [name, host] of Object.entries(HOSTS)) {
    it(`${name}: no ink in any 72 px padding band`, async () => {
      const g: SharedGrade = {
        host,
        grade: "A",
        pq: true,
        tlsVersion: "1.3",
        kexGroup: "X25519MLKEM768",
        certKeyAlgorithm: "ECDSA",
        certQuantumVulnerable: true,
        gradeReasons: [],
        checkedAt: "2026-12-14T12:00:02.000Z",
      };
      const img = decodePng(Buffer.from(await renderShareOgImage(g, font).arrayBuffer()));
      expect([img.w, img.h]).toEqual([OG_SIZE.width, OG_SIZE.height]);
      let right = 0;
      let bottom = 0;
      for (let y = 0; y < img.h; y++) for (let x = img.w - 72; x < img.w; x++) if (isInk(img.px(x, y))) right++;
      for (let y = img.h - 72; y < img.h; y++) for (let x = 0; x < img.w; x++) if (isInk(img.px(x, y))) bottom++;
      expect({ right, bottom }).toEqual({ right: 0, bottom: 0 });
    });
  }
});
