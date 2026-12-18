/**
 * Red-team PoC, checker-ui round 3 (unit level). Imports application code read-only.
 * Convention: each test asserts the SECURE behaviour, so a FAILING test = the attack worked.
 */
import { SharedGradeSchema, certQuantumStatus, gradeTls, toSharedGrade, type TlsCheckResponse } from "@quantumready/shared";
import { describe, expect, it } from "vitest";
import { parseEnv } from "@/lib/env";
import { OgPngCache, ogTextLines } from "@/server/og/share-image";
import { renderTlsReportPdf } from "@/server/report-pdf/render";
import { extractPdfText } from "@/server/report-pdf/testing";
import { loadFixture } from "@/server/checker-ui/store-contract";

// Generated filler, not a credential.
const FILL = "k".repeat(64);
const prod = (over: Record<string, string | undefined> = {}) => ({
  NODE_ENV: "production",
  NEXT_PUBLIC_APP_URL: "https://quantumready.example.eu",
  REDIS_URL: "redis://127.0.0.1:6379",
  TLS_WORKER_URL: "http://127.0.0.1:8081",
  TLS_WORKER_TOKEN: FILL,
  RATE_LIMIT_HMAC_KEY: FILL,
  TRUSTED_PROXY_HOPS: "1",
  DATABASE_URL: "postgres://127.0.0.1:5432/x",
  PRIVACY_CONTACT_EMAIL: "privacy@corp-fixture.eu",
  ...over,
});
// Callers assert on a boolean: a failing assertion must never print the parsed env (it holds generated keys).
const accepts = (over: Record<string, string | undefined>) => {
  try {
    return parseEnv(prod(over));
  } catch {
    return null;
  }
};

describe("RT3-1 SHARE_LINKS parsing: nothing but the exact word enables it", () => {
  it("control: the base production env parses, default disabled", () => expect(accepts({})?.SHARE_LINKS).toBe("disabled"));
  it.each(["", " ", "1", "true", "ENABLED", "enabled ", " enabled", "enabled\n", "disabled,enabled"])("%j never yields enabled", (v) => {
    expect(accepts({ SHARE_LINKS: v })?.SHARE_LINKS).not.toBe("enabled");
  });
  it.each(["Production", "prod", "production ", ""])("NODE_ENV=%j does not parse (no fallback to the dev default)", (v) => {
    expect(accepts({ NODE_ENV: v }) !== null, "accepted").toBe(false);
  });
});

describe("RT3-2 PRIVACY_CONTACT_EMAIL validation", () => {
  it.each([
    undefined, "", " ", "privacy@quantumready.invalid", "PRIVACY@QUANTUMREADY.INVALID", " privacy@x.invalid ", "privacy@x.invalid.", "privacy@invalid",
    "privacy@example.com", "privacy@EXAMPLE.com", "privacy@example.com.", "privacy@x.test", "privacy@x.local", "privacy@x.internal", "privacy@x.home.arpa",
    "privacy@x.onion", "privacy@[127.0.0.1]", "privacy@127.0.0.1", "privacy@x.1nvalid\u0000", "privacy@x.\u0131nvalid", "privacy@x.eu@y.invalid",
    "<b>x</b>@corp-fixture.eu", "a@corp-fixture.eu,b@corp-fixture.eu", "a@corp-fixture.eu\r\nBcc: b@corp-fixture.eu",
  ])("refuses %j", (v) => expect(accepts({ PRIVACY_CONTACT_EMAIL: v }) !== null, "accepted").toBe(false));
  it.each(["privacy@mail.example.com", "privacy@www.example.org", "privacy@x.alt"])("reserved, undeliverable name %j is refused", (v) => {
    expect(accepts({ PRIVACY_CONTACT_EMAIL: v }) !== null, "accepted").toBe(false);
  });
});

describe("RT3-3 certificate caveat suppression", () => {
  const mldsa = (signatureAlgorithm: string): TlsCheckResponse => {
    const r = structuredClone(loadFixture("grade-a-cert-mldsa.json"));
    (r.tls!.cert as { signatureAlgorithm: string }).signatureAlgorithm = signatureAlgorithm;
    return r;
  };
  it("a forged certQuantumVulnerable=false snapshot is refused by the schema", () => {
    const g = toSharedGrade(loadFixture("grade-a.json"))!;
    expect(g.certQuantumVulnerable).toBe(true);
    expect(SharedGradeSchema.safeParse({ ...g, certQuantumVulnerable: false }).success).toBe(false);
    expect(SharedGradeSchema.safeParse({ ...g, certKeyAlgorithm: "ML-DSA " }).success).toBe(false);
  });
  it.each(["ml-dsa", "ML-DSA-65", "", "SLH-DSA"])("near-miss algorithm %j is never safe", (a) => expect(certQuantumStatus(a as never)).not.toBe("safe"));
  it("control: an ML-DSA key with an ML-DSA signature has no caveat", () => expect(ogTextLines(toSharedGrade(mldsa("ML-DSA-65"))!).cert).toBeNull());
  it.each(["ECDSA-SHA256", "SHA256-RSA"])("ML-DSA key in a certificate SIGNED with %s still shows a caveat (OG image)", (sig) => {
    expect(ogTextLines(toSharedGrade(mldsa(sig))!).cert).not.toBeNull();
  });
  it("ML-DSA key in a certificate signed with ECDSA still shows a caveat (PDF)", async () => {
    const text = extractPdfText(await renderTlsReportPdf(toSharedGrade(mldsa("ECDSA-SHA256"))!, "en"));
    expect(text).toMatch(/not quantum-safe|not determined/i);
  });
});

describe("RT3-3b unknown certificate key on the live result page /check/{id}", () => {
  // The page (check-result.tsx) renders findings and gradeReasons only; it never calls certQuantumStatus.
  it("gradeTls gives the page something to warn with when the certificate key is unknown", () => {
    const tls = loadFixture("grade-a-cert-unknown.json").tls!;
    const g = gradeTls({ host: "pq.corp-fixture.eu", now: new Date("2026-12-14T12:00:00Z"), observation: tls });
    expect(g.grade).toBe("A");
    expect([...g.findings.map((f) => f.ruleId), ...g.gradeReasons].filter((x) => x.includes("cert"))).not.toEqual([]);
  });
});

describe("RT3-4 OG in-flight cache poisoning", () => {
  const now = new Date("2026-12-18T12:00:00Z");
  const later = new Date(now.getTime() + 60_000);
  const png = (n: number) => new Uint8Array([n]);
  it("a failed render shared by 10 waiters poisons nothing", async () => {
    const c = new OgPngCache();
    let fail!: (e: Error) => void;
    const first = Array.from({ length: 10 }, () => c.get("s", later, now, () => new Promise<Uint8Array>((_, rej) => (fail = rej))));
    const settled = Promise.allSettled(first);
    fail(new Error("render"));
    expect((await settled).every((r) => r.status === "rejected")).toBe(true);
    expect(await c.get("s", later, now, async () => png(2))).toEqual(png(2));
    expect(c.size).toBe(1);
  });
  it("a synchronously throwing render leaves no in-flight entry", async () => {
    const c = new OgPngCache();
    await expect(c.get("s", later, now, () => { throw new Error("sync"); })).rejects.toThrow("sync");
    expect(await c.get("s", later, now, async () => png(3))).toEqual(png(3));
  });
  it("concurrent renders of different snapshots never cross", async () => {
    const c = new OgPngCache(3);
    const out = await Promise.all(Array.from({ length: 40 }, (_, i) => c.get(`s${i % 8}`, later, now, async () => {
      await new Promise((r) => setTimeout(r, (i * 7) % 5));
      return png(i % 8);
    })));
    out.forEach((o, i) => expect(o[0]).toBe(i % 8));
    expect(c.size).toBeLessThanOrEqual(3);
  });
  it("an expired entry is not served, and a render for an expired snapshot is not stored", async () => {
    const c = new OgPngCache();
    await c.get("s", later, now, async () => png(1));
    expect(await c.get("s", later, later, async () => png(9))).toEqual(png(9));
    expect(c.size).toBe(0);
  });
});
