import { OG_SIZE, shareOgPng } from "@/server/og/share-image";
import { lookupShare } from "./lookup";

export const size = OG_SIZE;
export const contentType = "image/png";
export const alt = "QuantumReady TLS grade";

/**
 * 1200x630 PNG: host, grade, post-quantum yes/no, the certificate caveat (M-4) and "Not a
 * quantum-safety rating". Local font, no remote assets (T4). The rate limit runs on every
 * request; the PNG itself is cached per snapshot in process (L-3).
 */
export default async function Image({ params }: { params: Promise<{ token: string }> }) {
  const { token } = await params;
  const found = await lookupShare(token);
  const headers = { "Cache-Control": "no-store", "X-Robots-Tag": "noindex" };
  if (found.kind === "not_found") return new Response("Not found", { status: 404, headers });
  if (found.kind === "rate_limited") return new Response("Too many requests", { status: 429, headers });
  if (found.kind !== "ok") return new Response("Unavailable", { status: 503, headers });
  const png = await shareOgPng(found.grade, found.snapshotId, found.expiresAt, new Date());
  return new Response(Buffer.from(png), { status: 200, headers: { ...headers, "Content-Type": "image/png" } });
}
