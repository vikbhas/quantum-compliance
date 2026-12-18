import fs from "node:fs";
import path from "node:path";
import { renderToStaticMarkup } from "react-dom/server";
import { CertPublicKeyAlgorithmSchema, TlsCheckResponseSchema, certQuantumStatus, gradeTls, toSharedGrade } from "@quantumready/shared";
import { describe, expect, it, vi } from "vitest";
import { parseEnv } from "@/lib/env";
import { OgPngCache, ogTextLines } from "@/server/og/share-image";

vi.mock("next/navigation", () => ({ useRouter: () => ({ push: () => {} }) }));

/** Round 3 (test-engineer). Names starting with PROOF fail on purpose until the finding is fixed. */
const fixture = (n: string) => JSON.parse(fs.readFileSync(path.resolve(__dirname, "../../../test-fixtures/checker-ui", n), "utf8"));
const contact = (a: string) => parseEnv({ PRIVACY_CONTACT_EMAIL: a }).PRIVACY_CONTACT_EMAIL;

describe("SHARE_LINKS / PRIVACY_CONTACT_EMAIL parsing", () => {
  it.each(["", " enabled", "enabled ", "ENABLED", "0", "null"])("SHARE_LINKS=%j fails closed", (v) => {
    expect(() => parseEnv({ SHARE_LINKS: v })).toThrow(/SHARE_LINKS/);
  });
  it.each(["", " ", "p@x.invalid.", "p@X.INVALID", " p@example.com ", "p@localhost", "p@test", "p@[::1]", "p@host.local", "p@host.internal", "p@münchen.de", "p@a.eu,q@b.eu", `${"a".repeat(250)}@x.eu`])(
    "contact %j is refused",
    (a) => expect(() => contact(a)).toThrow(/PRIVACY_CONTACT_EMAIL/),
  );
  it("an IDN (punycode) company domain is accepted", () => {
    expect(contact("privacy@xn--mnchen-3ya.de")).toBe("privacy@xn--mnchen-3ya.de");
  });
  it.each(["p@mail.example.com", "p@quantumready.example.org"])("PROOF TE-checker-ui-r3-3: reserved subdomain %s is refused", (a) => {
    expect(() => contact(a)).toThrow(/PRIVACY_CONTACT_EMAIL/);
  });
});

describe("landing page with production defaults", () => {
  it("PROOF TE-checker-ui-r3-4: does not offer share links or the PDF while both are disabled", async () => {
    vi.stubEnv("SHARE_LINKS", "disabled");
    const { default: Home } = await import("@/app/page");
    const html = renderToStaticMarkup(await (Home as () => React.ReactNode | Promise<React.ReactNode>)());
    expect(html).not.toMatch(/create a share link|ask for the PDF/i);
  });
});

describe("OgPngCache in flight", () => {
  const later = new Date(2_000_000);
  const now = new Date(1_000_000);
  it("different snapshots never share a render", async () => {
    const c = new OgPngCache();
    const out = await Promise.all([1, 2].map((n) => c.get(`s${n}`, later, now, async () => new Uint8Array([n]))));
    expect(out.map((p) => p[0])).toEqual([1, 2]);
  });
  it("a synchronous throw and a rejection leave no stuck entry", async () => {
    const c = new OgPngCache();
    await expect(c.get("s", later, now, () => { throw new Error("sync"); })).rejects.toThrow("sync");
    await expect(c.get("s", later, now, () => Promise.reject(new Error("async")))).rejects.toThrow("async");
    expect((await c.get("s", later, now, async () => new Uint8Array([7])))[0]).toBe(7);
  });
  it("an expired snapshot is never stored; LRU bound holds under concurrency", async () => {
    const c = new OgPngCache(3);
    await c.get("x", now, now, async () => new Uint8Array(1));
    expect(c.size).toBe(0);
    await Promise.all(Array.from({ length: 50 }, (_, i) => c.get(`s${i}`, later, now, async () => new Uint8Array(1))));
    expect(c.size).toBe(3);
  });
});

describe("certQuantumStatus", () => {
  it("only ML-DSA is safe; every other enum value, null and unseen values are not", () => {
    for (const a of CertPublicKeyAlgorithmSchema.options) expect(certQuantumStatus(a) === "safe", a).toBe(a === "ML-DSA");
    for (const a of [null, "", "ml-dsa", "Ed448", "DSA", "__proto__"]) expect(certQuantumStatus(a as never)).toBe("undetermined");
  });
  it("PROOF TE-checker-ui-r3-5: an ML-DSA leaf signed by a classical CA is not shown without any certificate caveat", () => {
    const raw = fixture("grade-a-cert-mldsa.json");
    raw.tls.cert.signatureAlgorithm = "SHA256-RSA";
    const g = toSharedGrade(TlsCheckResponseSchema.parse(raw))!;
    expect(ogTextLines(g).cert).not.toBeNull();
  });
  it("PROOF TE-checker-ui-r3-6: an undetermined certificate key yields a finding on the live result page data", () => {
    const raw = fixture("grade-a-cert-unknown.json");
    const out = gradeTls({ host: raw.target, now: new Date(raw.finishedAt), observation: raw.tls });
    expect(out.grade).toBe("A");
    expect(out.findings.map((f) => f.ruleId).filter((r) => r.startsWith("tls.cert."))).not.toEqual([]);
  });
});
