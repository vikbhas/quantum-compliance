import { readFile } from "node:fs/promises";
import path from "node:path";
import { CERT_UNDETERMINED_EN, SharedGradeSchema, certQuantumStatus, type SharedGrade } from "@quantumready/shared";
import { ImageResponse } from "next/og";
import { appDir } from "@/lib/runtime";

/**
 * Open Graph image for /g/{token} (plan §2, T4). The font is a local file passed explicitly,
 * the text is ASCII (LDH host, grade letter, fixed copy), and nothing is loaded from the network.
 */
export const OG_SIZE = { width: 1200, height: 630 } as const;

/** M-4: always on the image, so a green "A" is never read as a quantum-safety rating. */
export const OG_NOT_A_RATING = "Not a quantum-safety rating";

let fontOnce: Promise<ArrayBuffer> | undefined;

/** L-3 (DA-checker-ui-8): the font file is read once per process. */
export function loadOgFont(): Promise<ArrayBuffer> {
  fontOnce ??= readFile(path.join(appDir(), "public", "fonts", "Geist-Regular.ttf")).then(
    (buf) => buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength) as ArrayBuffer,
    (e: unknown) => {
      fontOnce = undefined;
      throw e;
    },
  );
  return fontOnce;
}

/**
 * L-1 (TE-checker-ui-5): host font size by length, so up to 253 chars stay inside the padding.
 * Longer hosts also wrap (break-all) inside the fixed-width text column.
 */
export function hostFontSize(host: string): number {
  if (host.length <= 22) return 56;
  if (host.length <= 32) return 44;
  if (host.length <= 48) return 34;
  if (host.length <= 90) return 28;
  return 22;
}

/** The text lines of the image (also the M-4 test surface). */
export function ogTextLines(g: SharedGrade) {
  return {
    title: "QuantumReady TLS check",
    grade: g.grade,
    host: g.host,
    pq: `Post-quantum key exchange: ${g.pq ? "yes" : "no"}`,
    // M-4 caveat; F-9: an unknown or unobserved certificate key fails closed ("not determined").
    cert:
      g.certQuantumVulnerable && g.certKeyAlgorithm
        ? `Certificate: not quantum-safe (${g.certKeyAlgorithm})`
        : certQuantumStatus(g.certKeyAlgorithm) === "undetermined"
          ? CERT_UNDETERMINED_EN
          : null,
    footer: `Grade of one negotiated connection, checked ${g.checkedAt.slice(0, 10)}`,
    notARating: OG_NOT_A_RATING,
  };
}

const PADDING = 72;
/** Width of the text column right of the grade letter. */
const TEXT_COLUMN = OG_SIZE.width - 2 * PADDING - 180 - 40;

export function ogImageElement(snapshot: SharedGrade) {
  const g = SharedGradeSchema.parse(snapshot);
  const t = ogTextLines(g);
  return (
    <div
      style={{
        width: "100%",
        height: "100%",
        display: "flex",
        flexDirection: "column",
        justifyContent: "space-between",
        padding: PADDING,
        background: "#0f172a",
        color: "#f8fafc",
        fontFamily: "Geist",
      }}
    >
      <div style={{ display: "flex", fontSize: 32, color: "#94a3b8" }}>{t.title}</div>
      <div style={{ display: "flex", alignItems: "center", gap: 40 }}>
        <div style={{ display: "flex", width: 180, fontSize: 200, lineHeight: 1 }}>{t.grade}</div>
        <div style={{ display: "flex", flexDirection: "column", gap: 12, width: TEXT_COLUMN }}>
          <div style={{ display: "flex", fontSize: hostFontSize(g.host), wordBreak: "break-all", lineHeight: 1.15 }}>{t.host}</div>
          <div style={{ display: "flex", fontSize: 34, color: g.pq ? "#86efac" : "#fca5a5" }}>{t.pq}</div>
          {t.cert && (
            <div data-og="cert-caveat" style={{ display: "flex", fontSize: 30, color: "#fcd34d" }}>
              {t.cert}
            </div>
          )}
        </div>
      </div>
      <div style={{ display: "flex", flexDirection: "column", gap: 6, fontSize: 24, color: "#94a3b8" }}>
        <div style={{ display: "flex" }}>{t.footer}</div>
        <div style={{ display: "flex", color: "#e2e8f0" }}>{t.notARating}</div>
      </div>
    </div>
  );
}

export function renderShareOgImage(snapshot: SharedGrade, font: ArrayBuffer): ImageResponse {
  return new ImageResponse(ogImageElement(snapshot), {
    ...OG_SIZE,
    fonts: [{ name: "Geist", data: font, weight: 400, style: "normal" }],
  });
}

/**
 * L-3 (DA-checker-ui-8): rendered PNGs cached in process, keyed by snapshot id (a snapshot never
 * changes). Bounded LRU; an entry is never served after its snapshot's expires_at.
 */
export class OgPngCache {
  private readonly entries = new Map<string, { png: Uint8Array; expiresAt: number }>();
  /** F-8 (TE-checker-ui-r2-3): one render per snapshot at a time; concurrent misses share it. */
  private readonly inflight = new Map<string, Promise<Uint8Array>>();

  constructor(private readonly maxEntries = 100) {}

  get size(): number {
    return this.entries.size;
  }

  async get(snapshotId: string, expiresAt: Date, now: Date, render: () => Promise<Uint8Array>): Promise<Uint8Array> {
    const hit = this.entries.get(snapshotId);
    if (hit && hit.expiresAt > now.getTime()) {
      this.entries.delete(snapshotId);
      this.entries.set(snapshotId, hit);
      return hit.png;
    }
    this.entries.delete(snapshotId);
    const pending = this.inflight.get(snapshotId);
    if (pending) return pending;
    const p = render().then(
      (png) => {
        this.inflight.delete(snapshotId);
        if (expiresAt.getTime() > now.getTime()) {
          this.entries.set(snapshotId, { png, expiresAt: expiresAt.getTime() });
          while (this.entries.size > this.maxEntries) this.entries.delete(this.entries.keys().next().value!);
        }
        return png;
      },
      (e: unknown) => {
        // A failed render is never cached: the next request renders again.
        this.inflight.delete(snapshotId);
        throw e;
      },
    );
    this.inflight.set(snapshotId, p);
    return p;
  }
}

export const ogPngCache = new OgPngCache();

/** The PNG for a shared grade: font loaded once, render cached per snapshot. */
export function shareOgPng(grade: SharedGrade, snapshotId: string, expiresAt: Date, now: Date, cache = ogPngCache): Promise<Uint8Array> {
  return cache.get(snapshotId, expiresAt, now, async () => {
    const res = renderShareOgImage(grade, await loadOgFont());
    return new Uint8Array(await res.arrayBuffer());
  });
}
