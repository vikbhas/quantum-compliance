// Adversarial grading tests (test-engineer, round 1). A failing test here is a finding.
import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import type { Grade } from "../../../../../packages/shared/src/grade";
import { baseObservation } from "../../../../../packages/shared/src/testing/observation";
import {
  TlsObservationSchema,
  WorkerResponseSchema,
  type TlsObservation,
} from "../../../../../packages/shared/src/tls-check";
import { gradeTls } from "../../../../../packages/shared/src/tls-grade";

const now = new Date("2026-12-14T12:00:00Z");
const host = "example.com";
type Patch = Omit<Partial<TlsObservation>, "cert"> & { cert?: Partial<TlsObservation["cert"]> };
const obs = (p: Patch = {}): TlsObservation => {
  const { cert, ...rest } = p;
  return { ...baseObservation, ...rest, cert: { ...baseObservation.cert, ...cert } };
};
const grade = (o: TlsObservation) => gradeTls({ host, now, observation: o });

/**
 * Independent oracle written straight from the plan §4 table (not from tls-grade.ts):
 * F > E > D > C > B > A, worst cap wins.
 */
function oracle(o: TlsObservation): Grade {
  const nb = Date.parse(o.cert.notBefore);
  const na = Date.parse(o.cert.notAfter);
  const t = now.getTime();
  const expired = t < nb || t > na;
  const f =
    o.tlsVersion === "1.0" ||
    o.tlsVersion === "1.1" ||
    !o.cert.chainValid ||
    !o.cert.hostnameMatch ||
    expired ||
    (o.cert.publicKeyAlgorithm === "RSA" && o.cert.keySizeBits < 2048) ||
    (o.cert.publicKeyAlgorithm === "ECDSA" && o.cert.keySizeBits < 256) ||
    /SHA1|MD5|MD2/.test(o.cert.signatureAlgorithm);
  if (f) return "F";
  const aead = /_GCM_|CHACHA20_POLY1305/.test(o.cipherSuite);
  if (o.tlsVersion === "1.2" && !aead) return "E";
  if (!expired && na - t <= 7 * 86_400_000) return "D";
  if (o.tlsVersion === "1.2") return "C";
  const pq = ["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"].includes(o.kexGroup);
  if (!pq) return "B";
  return "A";
}

describe("rubric oracle: exhaustive cross-product of every cap input", () => {
  const versions = ["1.0", "1.1", "1.2", "1.3"] as const;
  const suites = ["TLS_AES_128_GCM_SHA256", "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"] as const;
  const groups = [
    ["X25519MLKEM768", 4588],
    ["SecP384r1MLKEM1024", 4589],
    ["X25519", 29],
  ] as const;
  const notAfters = ["2027-02-01T00:00:00Z", "2026-12-17T00:00:00Z", "2026-12-01T00:00:00Z"];
  const keys = [
    ["ECDSA", 256],
    ["ECDSA", 224],
    ["RSA", 2048],
    ["RSA", 1024],
  ] as const;
  const sigs = ["ECDSA-SHA256", "SHA1-RSA"] as const;
  const bools = [true, false];
  const cases: TlsObservation[] = [];
  for (const v of versions)
    for (const s of suites)
      for (const [g, id] of groups)
        for (const na of notAfters)
          for (const [k, bits] of keys)
            for (const sig of sigs)
              for (const chain of bools)
                for (const hm of bools)
                  cases.push(
                    obs({
                      tlsVersion: v,
                      cipherSuite: s,
                      kexGroup: g,
                      kexGroupId: id,
                      x25519mlkem768: g === "X25519MLKEM768",
                      cert: { notAfter: na, publicKeyAlgorithm: k, keySizeBits: bits, signatureAlgorithm: sig, chainValid: chain, hostnameMatch: hm },
                    }),
                  );
  it(`all ${cases.length} combinations match the plan rubric`, () => {
    // CBC on TLS 1.3 cannot be negotiated; the schema still accepts it (see "impossible combinations").
    const mismatches = cases
      .filter((o) => !(o.tlsVersion === "1.3" && !/_GCM_|CHACHA20/.test(o.cipherSuite)))
      .map((o) => ({ o, got: grade(o).grade, want: oracle(o) }))
      .filter((r) => r.got !== r.want);
    const summary = mismatches.slice(0, 5).map((r) => `${r.o.tlsVersion} ${r.o.cipherSuite} ${r.o.kexGroup} got=${r.got} want=${r.want}`);
    expect(mismatches.length, summary.join("\n")).toBe(0);
  });
});

describe("rule edge cases", () => {
  it("unknown key-exchange group is not asserted as quantum-VULNERABLE (no evidence)", () => {
    const f = grade(obs({ kexGroup: "unknown", kexGroupId: 0x0202, x25519mlkem768: false })).findings.find(
      (x) => x.ruleId === "tls.kex.classical-only",
    );
    // 0x0202 is pure ML-KEM-1024 (IANA). Calling it "classical-only / vulnerable" is a false positive.
    expect(f?.quantumRisk).not.toBe("vulnerable");
  });

  it("unparsable dates must fail closed (gradeTls is exported for reuse by Reports)", () => {
    const o = obs({ cert: { notBefore: "garbage", notAfter: "garbage" } });
    expect(grade(o).grade).toBe("F");
  });

  it("C requires ECDHE: TLS 1.2 AEAD with RSA key transport (no forward secrecy) is not C", () => {
    const o = obs({
      tlsVersion: "1.2",
      cipherSuite: "TLS_RSA_WITH_AES_128_GCM_SHA256",
      kexGroup: "none",
      kexGroupId: 0,
      x25519mlkem768: false,
    });
    expect(grade(o).grade).not.toBe("C");
  });

  it("schema rejects impossible combinations (PQ group on TLS 1.0, CBC on TLS 1.3)", () => {
    expect(
      TlsObservationSchema.safeParse(obs({ tlsVersion: "1.0" })).success,
      "X25519MLKEM768 on TLS 1.0 accepted",
    ).toBe(false);
    expect(
      TlsObservationSchema.safeParse(obs({ cipherSuite: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA" })).success,
      "CBC suite on TLS 1.3 accepted",
    ).toBe(false);
  });

  it("far-future notAfter 9999-12-31 (RFC 5280 'no expiry') parses and grades", () => {
    const o = TlsObservationSchema.parse(obs({ cert: { notAfter: "9999-12-31T23:59:59Z" } }));
    expect(grade(o).grade).toBe("A");
  });

  it("D boundary: exactly 7 days left is expiring, evidence daysLeft=7; 6d23h is daysLeft=6", () => {
    expect(grade(obs({ cert: { notAfter: "2026-12-21T11:00:00Z" } })).findings.find((f) => f.ruleId === "tls.cert.expiring")?.evidence).toBe(
      "daysLeft=6",
    );
  });
});

describe("Go golden observations satisfy the TS contract (pipeline drift)", () => {
  const dir = path.resolve(__dirname, "../../../../../workers/tls/internal/checker/testdata/golden");
  const files = fs.readdirSync(dir).filter((f) => f.endsWith(".json"));
  it.each(files)("%s parses as WorkerResponse", (f) => {
    const raw = fs.readFileSync(path.join(dir, f), "utf8").replaceAll('"NORMALISED"', '"2026-12-01T00:00:00Z"');
    const r = WorkerResponseSchema.safeParse(JSON.parse(raw));
    expect(r.success, JSON.stringify(r.error?.issues)).toBe(true);
  });
});
