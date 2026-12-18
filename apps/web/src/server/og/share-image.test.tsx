import fs from "node:fs";
import type * as FsPromises from "node:fs/promises";
import path from "node:path";
import { TlsCheckResponseSchema, toSharedGrade, type SharedGrade } from "@quantumready/shared";
import { afterEach, describe, expect, it, vi } from "vitest";

const readFileCalls = vi.hoisted(() => ({ n: 0 }));
vi.mock("node:fs/promises", async (importOriginal) => {
  const orig = await importOriginal<typeof FsPromises>();
  return {
    ...orig,
    readFile: (...args: Parameters<typeof orig.readFile>) => {
      readFileCalls.n++;
      return orig.readFile(...args);
    },
  };
});

const { OG_NOT_A_RATING, OG_SIZE, OgPngCache, hostFontSize, loadOgFont, ogImageElement, ogTextLines, renderShareOgImage, shareOgPng } =
  await import("./share-image");

const FIXTURES = path.resolve(__dirname, "../../../test-fixtures/checker-ui");
const fixture = (name: string): SharedGrade =>
  toSharedGrade(TlsCheckResponseSchema.parse(JSON.parse(fs.readFileSync(path.join(FIXTURES, name), "utf8"))))!;

const grade: SharedGrade = fixture("grade-a.json");

afterEach(() => vi.unstubAllGlobals());

/** Every string in a React element tree. */
function texts(node: unknown): string[] {
  if (typeof node === "string") return [node];
  if (Array.isArray(node)) return node.flatMap(texts);
  if (node && typeof node === "object" && "props" in node) return texts((node as { props: { children?: unknown } }).props.children);
  return [];
}

describe("share OG image (T4)", () => {
  it("renders a 1200x630 PNG from the bundled font with zero network calls", async () => {
    // satori/yoga load their own wasm from an inline data: URL; that is not network I/O.
    const realFetch = globalThis.fetch;
    const network: string[] = [];
    vi.stubGlobal(
      "fetch",
      vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input instanceof Request ? input.url : input);
        if (url.startsWith("data:")) return realFetch(input, init);
        network.push(url);
        return Promise.reject(new Error("network forbidden in OG rendering"));
      }),
    );
    const res = renderShareOgImage(grade, await loadOgFont());
    const png = Buffer.from(await res.arrayBuffer());
    expect(png.subarray(0, 8).toString("hex")).toBe("89504e470d0a1a0a");
    expect(png.readUInt32BE(16)).toBe(OG_SIZE.width);
    expect(png.readUInt32BE(20)).toBe(OG_SIZE.height);
    expect(res.headers.get("content-type")).toBe("image/png");
    expect(network).toEqual([]);
  });

  it("T2: refuses a host outside the LDH schema", async () => {
    expect(() => renderShareOgImage({ ...grade, host: "<img src=x>" }, new ArrayBuffer(8))).toThrow();
  });
});

describe("M-4 (DA-1): certificate caveat on the OG image", () => {
  it("grade-a.json (an A with an ECDSA certificate) shows the caveat and 'Not a quantum-safety rating'", () => {
    expect(grade).toMatchObject({ grade: "A", pq: true, certQuantumVulnerable: true });
    const all = texts(ogImageElement(grade));
    expect(all).toContain("Certificate: not quantum-safe (ECDSA)");
    expect(all).toContain(OG_NOT_A_RATING);
    expect(OG_NOT_A_RATING).toBe("Not a quantum-safety rating");
  });

  it("negative: no caveat for an ML-DSA certificate, but always 'Not a quantum-safety rating'", () => {
    const g = fixture("grade-a-cert-mldsa.json");
    expect(g).toMatchObject({ certKeyAlgorithm: "ML-DSA", certQuantumVulnerable: false });
    expect(ogTextLines(g).cert).toBeNull();
    const all = texts(ogImageElement(g));
    expect(all.join("\n")).not.toMatch(/not quantum-safe|not determined/);
    expect(all).toContain(OG_NOT_A_RATING);
  });

  it("F-9 (DA-checker-ui-r2-6) positive: an unknown or unobserved certificate key shows 'quantum safety not determined'", () => {
    for (const g of [fixture("grade-a-cert-unknown.json"), { ...grade, certKeyAlgorithm: null, certQuantumVulnerable: false }]) {
      expect(ogTextLines(g).cert).toBe("Certificate: quantum safety not determined");
      const all = texts(ogImageElement(g));
      expect(all).toContain("Certificate: quantum safety not determined");
      expect(all.join("\n")).not.toMatch(/not quantum-safe/);
    }
    // An ECDSA certificate keeps the stronger caveat.
    expect(ogTextLines(grade).cert).toBe("Certificate: not quantum-safe (ECDSA)");
  });
});

describe("L-1: host font size shrinks with length", () => {
  it("is monotonic and bounded", () => {
    const sizes = [1, 22, 23, 32, 33, 48, 49, 90, 91, 253].map((n) => hostFontSize("a".repeat(n)));
    expect(sizes).toEqual([56, 56, 44, 44, 34, 34, 28, 28, 22, 22]);
  });
});

describe("L-3 (DA-checker-ui-8): font read once, PNG cached per snapshot", () => {
  it("loadOgFont reads the file once per server instance", async () => {
    const before = readFileCalls.n;
    const a = await loadOgFont();
    const b = await loadOgFont();
    expect(a).toBe(b);
    expect(readFileCalls.n - before).toBe(0); // already loaded by the render test above
    expect(readFileCalls.n).toBe(1);
  });

  it("the second request for a snapshot neither reads the font nor re-renders", async () => {
    const cache = new OgPngCache(10);
    const now = new Date("2026-12-14T12:00:00Z");
    const expires = new Date("2027-01-13T12:00:00Z");
    const reads = readFileCalls.n;
    const a = await shareOgPng(grade, "snap-1", expires, now, cache);
    const render = vi.fn(async () => new Uint8Array([1]));
    const b = await cache.get("snap-1", expires, now, render);
    expect(b).toBe(a);
    expect(render).not.toHaveBeenCalled();
    expect(readFileCalls.n).toBe(reads);
  });

  it("never serves an entry after the snapshot's expires_at; LRU is bounded", async () => {
    const cache = new OgPngCache(2);
    const t0 = new Date("2026-12-14T12:00:00Z");
    const exp = new Date(t0.getTime() + 1000);
    const render = vi.fn(async () => new Uint8Array([7]));
    await cache.get("s", exp, t0, render);
    await cache.get("s", exp, new Date(t0.getTime() + 999), render);
    expect(render).toHaveBeenCalledTimes(1);
    await cache.get("s", exp, new Date(t0.getTime() + 1000), render);
    expect(render).toHaveBeenCalledTimes(2);
    expect(cache.size).toBe(0); // expired: not stored again
    const far = new Date(t0.getTime() + 86_400_000);
    await cache.get("a", far, t0, render);
    await cache.get("b", far, t0, render);
    await cache.get("a", far, t0, render); // a becomes most recent
    await cache.get("c", far, t0, render); // evicts b
    expect(cache.size).toBe(2);
    const n = render.mock.calls.length;
    await cache.get("a", far, t0, render);
    expect(render.mock.calls.length).toBe(n);
    await cache.get("b", far, t0, render);
    expect(render.mock.calls.length).toBe(n + 1);
  });

  it("a failed font read is retried next time", async () => {
    vi.resetModules();
    const fresh = await import("./share-image");
    const runtime = await import("@/lib/runtime");
    const spy = vi.spyOn(runtime, "appDir").mockReturnValueOnce("/nonexistent-qr-dir");
    await expect(fresh.loadOgFont()).rejects.toThrow();
    spy.mockRestore();
    expect((await fresh.loadOgFont()).byteLength).toBeGreaterThan(1000);
  });
});

describe("F-8 (TE-checker-ui-r2-3): OgPngCache in-flight de-duplication (moved from tests/adversarial/round-2)", () => {
  const NOW = new Date("2026-12-14T12:00:00Z");
  const LATER = new Date("2027-01-13T12:00:00Z");
  const png = new Uint8Array([137, 80, 78, 71]);

  it("20 concurrent misses for the same snapshot render once and all get the same PNG", async () => {
    const c = new OgPngCache(10);
    let renders = 0;
    const render = async () => {
      renders++;
      await new Promise((r) => setTimeout(r, 20));
      return png;
    };
    const out = await Promise.all(Array.from({ length: 20 }, () => c.get("hot", LATER, NOW, render)));
    expect(renders).toBe(1);
    expect(out.every((p) => p === png)).toBe(true);
    // Different snapshots are not merged.
    await Promise.all([c.get("a", LATER, NOW, render), c.get("b", LATER, NOW, render)]);
    expect(renders).toBe(3);
  });

  it("a rejected render is not cached: every waiter sees the error and the next request renders again", async () => {
    const c = new OgPngCache(10);
    let renders = 0;
    const failing = async () => {
      renders++;
      await new Promise((r) => setTimeout(r, 5));
      throw new Error("render failed");
    };
    const results = await Promise.allSettled(Array.from({ length: 5 }, () => c.get("x", LATER, NOW, failing)));
    expect(results.every((r) => r.status === "rejected")).toBe(true);
    expect(renders).toBe(1);
    expect(c.size).toBe(0);
    expect(await c.get("x", LATER, NOW, async () => (renders++, png))).toBe(png);
    expect(renders).toBe(2);
  });

  it("never serves an entry at or after expires_at, even if it was cached; an expired snapshot is never cached", async () => {
    const c = new OgPngCache(10);
    let renders = 0;
    const render = async () => (renders++, png);
    await c.get("s1", LATER, NOW, render);
    await c.get("s1", LATER, new Date(LATER.getTime() - 1), render);
    expect(renders).toBe(1);
    await c.get("s1", LATER, LATER, render);
    expect(renders).toBe(2);
    expect(c.size).toBe(0);
    await c.get("old", NOW, NOW, render);
    expect(c.size).toBe(0);
  });
});
