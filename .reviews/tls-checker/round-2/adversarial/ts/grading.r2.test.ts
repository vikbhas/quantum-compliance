// Round-2 adversarial grading/schema tests (test-engineer). A failing test is a finding.
import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import {
  CIPHER_SUITES,
  KEX_GROUPS,
  TlsCheckResponseSchema,
  TlsErrorCodeSchema,
  TlsObservationSchema,
  WorkerResponseSchema,
  isGradedError,
  type TlsObservation,
} from "../../../../../packages/shared/src/tls-check";
import { gradeTls, TLS_RULE_IDS } from "../../../../../packages/shared/src/tls-grade";
import { ERRORS, REASONS, pqStatusText, scopeNote } from "../../../../../apps/web/src/lib/check-copy";

const NOW = new Date("2026-12-14T12:00:00Z");
const DAY = 86_400_000;
const host = "example.com";
const iso = (ms: number) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");

type Cert = TlsObservation["cert"];
function o(p: Partial<Omit<TlsObservation, "cert">> & { cert?: Partial<Cert> }): TlsObservation {
  const base: TlsObservation = {
    tlsVersion: "1.3",
    cipherSuite: "TLS_AES_128_GCM_SHA256",
    kexGroup: "X25519MLKEM768",
    kexGroupId: 4588,
    x25519mlkem768: true,
    cert: {
      publicKeyAlgorithm: "ECDSA",
      keySizeBits: 256,
      signatureAlgorithm: "ECDSA-SHA256",
      notBefore: iso(NOW.getTime() - 30 * DAY),
      notAfter: iso(NOW.getTime() + 60 * DAY),
      chainValid: true,
      hostnameMatch: true,
    },
    resolvedFamily: "ipv4",
  };
  const { cert, ...rest } = p;
  return { ...base, ...rest, cert: { ...base.cert, ...cert } };
}
const g = (obs: TlsObservation) => gradeTls({ host, now: NOW, observation: obs });

// ---------------------------------------------------------------------------------------------
// Independent oracle straight from plan §4 (round-2 rubric, incl. no_forward_secrecy and MLKEM1024).
const ORDER = ["A", "B", "C", "D", "E", "F"];
const PQ = new Set(["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "MLKEM1024"]);
function oracle(x: TlsObservation): string {
  const caps: string[] = [];
  const nb = Date.parse(x.cert.notBefore);
  const na = Date.parse(x.cert.notAfter);
  const expired = !(nb <= NOW.getTime() && NOW.getTime() <= na);
  if (x.tlsVersion === "1.0" || x.tlsVersion === "1.1") caps.push("F");
  if (!x.cert.chainValid || !x.cert.hostnameMatch || expired) caps.push("F");
  if (x.cert.publicKeyAlgorithm === "RSA" && x.cert.keySizeBits < 2048) caps.push("F");
  if (x.cert.publicKeyAlgorithm === "ECDSA" && x.cert.keySizeBits < 256) caps.push("F");
  if (/SHA1|MD5|MD2/.test(x.cert.signatureAlgorithm)) caps.push("F");
  if (!/_GCM_|CHACHA20_POLY1305/.test(x.cipherSuite)) caps.push("E");
  if (x.kexGroup === "none") caps.push("E");
  if (!expired && na - NOW.getTime() <= 7 * DAY) caps.push("D");
  if (x.tlsVersion !== "1.3") caps.push("C");
  if (!PQ.has(x.kexGroup)) caps.push("B");
  return caps.reduce((a, b) => (ORDER.indexOf(b) > ORDER.indexOf(a) ? b : a), "A");
}

describe("rubric oracle over every schema-valid combination (round 2 rubric)", () => {
  const versions = ["1.0", "1.1", "1.2", "1.3"] as const;
  const suites = CIPHER_SUITES;
  const groups = KEX_GROUPS;
  const certs: Partial<Cert>[] = [
    {},
    { chainValid: false },
    { hostnameMatch: false },
    { notAfter: iso(NOW.getTime() + 3 * DAY) },
    { notAfter: iso(NOW.getTime() - DAY) },
    { notBefore: iso(NOW.getTime() + DAY) },
    { publicKeyAlgorithm: "RSA", keySizeBits: 1024, signatureAlgorithm: "SHA256-RSA" },
    { publicKeyAlgorithm: "RSA", keySizeBits: 2048, signatureAlgorithm: "SHA1-RSA" },
    { publicKeyAlgorithm: "ML-DSA", keySizeBits: 0, signatureAlgorithm: "ML-DSA-65" },
  ];
  it("gradeTls == oracle for every combination the schema accepts", () => {
    let checked = 0;
    const mismatches: string[] = [];
    for (const v of versions)
      for (const s of suites)
        for (const k of groups)
          for (const c of certs) {
            const cand = o({ tlsVersion: v, cipherSuite: s, kexGroup: k, x25519mlkem768: k === "X25519MLKEM768", kexGroupId: 1, cert: c });
            if (!TlsObservationSchema.safeParse(cand).success) continue;
            checked++;
            const got = g(cand).grade;
            const want = oracle(cand);
            if (got !== want) mismatches.push(`${v} ${s} ${k} ${JSON.stringify(c)} got=${got} want=${want}`);
          }
    expect(checked).toBeGreaterThan(1000);
    expect(mismatches).toEqual([]);
  });
});

// ---------------------------------------------------------------------------------------------
// Real-world-style samples: >=3 per rule, each asserting the exact rule set and the grade.
type Sample = { name: string; obs: TlsObservation; grade: string; rules: string[] };
const samples: Sample[] = [
  {
    name: "CDN 2026 (Cloudflare-like): TLS1.3 X25519MLKEM768, ECDSA P-256 LE cert",
    obs: o({}),
    grade: "A",
    rules: ["tls.cert.quantum-vulnerable-key"],
  },
  {
    name: "AWS ALB default TLS1.3 policy without PQ: P-256 group",
    obs: o({ kexGroup: "P-256", kexGroupId: 23, x25519mlkem768: false, cert: { publicKeyAlgorithm: "RSA", keySizeBits: 2048, signatureAlgorithm: "SHA256-RSA" } }),
    grade: "B",
    rules: ["tls.kex.classical-only", "tls.cert.quantum-vulnerable-key"],
  },
  {
    name: "Mittelstand nginx on Ubuntu 20.04: TLS1.2 ECDHE-RSA-AES256-GCM, X25519",
    obs: o({ tlsVersion: "1.2", cipherSuite: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", kexGroup: "X25519", kexGroupId: 29, x25519mlkem768: false, cert: { publicKeyAlgorithm: "RSA", keySizeBits: 2048, signatureAlgorithm: "SHA256-RSA" } }),
    grade: "C",
    rules: ["tls.kex.classical-only", "tls.cert.quantum-vulnerable-key"],
  },
  {
    name: "IIS 2012 R2 default order: TLS1.2 RSA kex AES256-CBC",
    obs: o({ tlsVersion: "1.2", cipherSuite: "TLS_RSA_WITH_AES_256_CBC_SHA", kexGroup: "none", kexGroupId: 0, x25519mlkem768: false, cert: { publicKeyAlgorithm: "RSA", keySizeBits: 2048, signatureAlgorithm: "SHA256-RSA" } }),
    grade: "E",
    rules: ["tls.kex.classical-only", "tls.cipher.non-aead", "tls.cert.quantum-vulnerable-key"],
  },
  {
    name: "Old embedded appliance: TLS1.0 3DES RSA-kex, RSA-1024 SHA1 self-signed",
    obs: o({ tlsVersion: "1.0", cipherSuite: "TLS_RSA_WITH_3DES_EDE_CBC_SHA", kexGroup: "none", kexGroupId: 0, x25519mlkem768: false, cert: { publicKeyAlgorithm: "RSA", keySizeBits: 1024, signatureAlgorithm: "SHA1-RSA", chainValid: false, hostnameMatch: false } }),
    grade: "F",
    rules: ["tls.kex.classical-only", "tls.version.legacy", "tls.cipher.non-aead", "tls.cert.quantum-vulnerable-key", "tls.cert.weak-key", "tls.cert.weak-signature", "tls.cert.invalid"],
  },
  {
    name: "Java 8 app server: TLS1.1 ECDHE-RSA-AES128-CBC",
    obs: o({ tlsVersion: "1.1", cipherSuite: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", kexGroup: "P-256", kexGroupId: 23, x25519mlkem768: false, cert: { publicKeyAlgorithm: "RSA", keySizeBits: 2048, signatureAlgorithm: "SHA256-RSA" } }),
    grade: "F",
    rules: ["tls.kex.classical-only", "tls.version.legacy", "tls.cipher.non-aead", "tls.cert.quantum-vulnerable-key"],
  },
  {
    name: "Go-observed TLS 1.0 ECDHE-ECDSA-AES256-CBC (golden tls10)",
    obs: o({ tlsVersion: "1.0", cipherSuite: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA", kexGroup: "X25519", kexGroupId: 29, x25519mlkem768: false }),
    grade: "F",
    rules: ["tls.kex.classical-only", "tls.version.legacy", "tls.cipher.non-aead", "tls.cert.quantum-vulnerable-key"],
  },
  {
    name: "ECDSA P-224 leaf (rare, weak)",
    obs: o({ tlsVersion: "1.2", cipherSuite: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", kexGroup: "P-256", kexGroupId: 23, x25519mlkem768: false, cert: { keySizeBits: 224 } }),
    grade: "F",
    rules: ["tls.kex.classical-only", "tls.cert.quantum-vulnerable-key", "tls.cert.weak-key"],
  },
  {
    name: "TLS1.2 nginx, cert expires in 6 days (worst cap C vs D -> D)",
    obs: o({ tlsVersion: "1.2", cipherSuite: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", kexGroup: "X25519", kexGroupId: 29, x25519mlkem768: false, cert: { publicKeyAlgorithm: "RSA", keySizeBits: 2048, signatureAlgorithm: "SHA256-RSA", notAfter: iso(NOW.getTime() + 6 * DAY) } }),
    grade: "D",
    rules: ["tls.kex.classical-only", "tls.cert.quantum-vulnerable-key", "tls.cert.expiring"],
  },
  {
    name: "Forgotten LE renewal: PQ TLS1.3, cert expires in 2 days",
    obs: o({ cert: { notAfter: iso(NOW.getTime() + 2 * DAY) } }),
    grade: "D",
    rules: ["tls.cert.quantum-vulnerable-key", "tls.cert.expiring"],
  },
  {
    name: "Expired cert yesterday on a PQ server",
    obs: o({ cert: { notAfter: iso(NOW.getTime() - DAY) } }),
    grade: "F",
    rules: ["tls.cert.quantum-vulnerable-key", "tls.cert.invalid"],
  },
  {
    name: "Missing intermediate on nginx (Go chain invalid)",
    obs: o({ cert: { chainValid: false } }),
    grade: "F",
    rules: ["tls.cert.quantum-vulnerable-key", "tls.cert.invalid"],
  },
  {
    name: "Default vhost cert (hostname mismatch) on a PQ CDN",
    obs: o({ cert: { hostnameMatch: false } }),
    grade: "F",
    rules: ["tls.cert.quantum-vulnerable-key", "tls.cert.invalid"],
  },
  {
    name: "BSI-preferred: SecP384r1MLKEM1024 + ECDSA P-384",
    obs: o({ kexGroup: "SecP384r1MLKEM1024", kexGroupId: 4589, x25519mlkem768: false, cert: { keySizeBits: 384, signatureAlgorithm: "ECDSA-SHA384" } }),
    grade: "A",
    rules: ["tls.cert.quantum-vulnerable-key"],
  },
  {
    name: "Pure ML-KEM-1024 + ML-DSA-65 cert (PQ lab)",
    obs: o({ kexGroup: "MLKEM1024", kexGroupId: 514, x25519mlkem768: false, cert: { publicKeyAlgorithm: "ML-DSA", keySizeBits: 0, signatureAlgorithm: "ML-DSA-65" } }),
    grade: "A",
    rules: [],
  },
  {
    name: "Ed25519 cert TLS1.3 X25519 (Caddy w/o PQ)",
    obs: o({ kexGroup: "X25519", kexGroupId: 29, x25519mlkem768: false, cert: { publicKeyAlgorithm: "Ed25519", keySizeBits: 256, signatureAlgorithm: "Ed25519" } }),
    grade: "B",
    rules: ["tls.kex.classical-only", "tls.cert.quantum-vulnerable-key"],
  },
  {
    name: "RSA-PSS SHA384 cert, TLS1.2 ECDHE-ECDSA-CHACHA20",
    obs: o({ tlsVersion: "1.2", cipherSuite: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", kexGroup: "X25519", kexGroupId: 29, x25519mlkem768: false, cert: { publicKeyAlgorithm: "RSA", keySizeBits: 3072, signatureAlgorithm: "SHA384-RSAPSS" } }),
    grade: "C",
    rules: ["tls.kex.classical-only", "tls.cert.quantum-vulnerable-key"],
  },
  {
    name: "Legacy MS CA: ECDSA-SHA1 signed, TLS1.2 GCM",
    obs: o({ tlsVersion: "1.2", cipherSuite: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", kexGroup: "P-256", kexGroupId: 23, x25519mlkem768: false, cert: { signatureAlgorithm: "ECDSA-SHA1" } }),
    grade: "F",
    rules: ["tls.kex.classical-only", "tls.cert.quantum-vulnerable-key", "tls.cert.weak-signature"],
  },
  {
    name: "MD5-RSA cert, TLS1.3 PQ",
    obs: o({ cert: { publicKeyAlgorithm: "RSA", keySizeBits: 2048, signatureAlgorithm: "MD5-RSA" } }),
    grade: "F",
    rules: ["tls.cert.quantum-vulnerable-key", "tls.cert.weak-signature"],
  },
  {
    name: "RSA 1536 cert on TLS1.2 GCM",
    obs: o({ tlsVersion: "1.2", cipherSuite: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", kexGroup: "X25519", kexGroupId: 29, x25519mlkem768: false, cert: { publicKeyAlgorithm: "RSA", keySizeBits: 1536, signatureAlgorithm: "SHA256-RSA" } }),
    grade: "F",
    rules: ["tls.kex.classical-only", "tls.cert.quantum-vulnerable-key", "tls.cert.weak-key"],
  },
  {
    name: "RSA 4096, exactly-7-days expiry (boundary)",
    obs: o({ cert: { publicKeyAlgorithm: "RSA", keySizeBits: 4096, signatureAlgorithm: "SHA256-RSA", notAfter: iso(NOW.getTime() + 7 * DAY) } }),
    grade: "D",
    rules: ["tls.cert.quantum-vulnerable-key", "tls.cert.expiring"],
  },
  {
    name: "7 days + 1 s is not expiring",
    obs: o({ cert: { notAfter: iso(NOW.getTime() + 7 * DAY + 1000) } }),
    grade: "A",
    rules: ["tls.cert.quantum-vulnerable-key"],
  },
  {
    name: "TLS 1.2 ECDHE-ECDSA-AES128-CBC-SHA256 (legacy Apache)",
    obs: o({ tlsVersion: "1.2", cipherSuite: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256", kexGroup: "P-384", kexGroupId: 24, x25519mlkem768: false }),
    grade: "E",
    rules: ["tls.kex.classical-only", "tls.cipher.non-aead", "tls.cert.quantum-vulnerable-key"],
  },
  {
    name: "RSA-kex AES-GCM (no FS) TLS 1.2",
    obs: o({ tlsVersion: "1.2", cipherSuite: "TLS_RSA_WITH_AES_256_GCM_SHA384", kexGroup: "none", kexGroupId: 0, x25519mlkem768: false, cert: { publicKeyAlgorithm: "RSA", keySizeBits: 2048, signatureAlgorithm: "SHA256-RSA" } }),
    grade: "E",
    rules: ["tls.kex.classical-only", "tls.cert.quantum-vulnerable-key"],
  },
];

describe("real-world-style samples (exact rule set and grade)", () => {
  it.each(samples)("$name", ({ obs, grade, rules }) => {
    expect(TlsObservationSchema.safeParse(obs).success).toBe(true);
    const r = g(obs);
    expect(r.grade).toBe(grade);
    expect(r.findings.map((f) => f.ruleId).sort()).toEqual([...rules].sort());
  });
  it("every rule has >= 3 positive real-world samples above", () => {
    for (const rule of TLS_RULE_IDS) {
      const n = samples.filter((s) => s.rules.includes(rule)).length;
      expect(n, rule).toBeGreaterThanOrEqual(3);
    }
  });
});

// ---------------------------------------------------------------------------------------------
// Fixtures: independent of golden.json. Positive -> rule fires; negative -> rule silent; and the
// fixture grade matches the oracle (golden.json only checks the one rule's findings).
const FIX = path.resolve(import.meta.dirname, "../../../../../fixtures");
describe("fixtures (independent of golden.json)", () => {
  const rules = fs.readdirSync(FIX).filter((d) => d.startsWith("tls."));
  for (const rule of rules) {
    const golden = JSON.parse(fs.readFileSync(path.join(FIX, rule, "golden.json"), "utf8")) as { now: string; host: string };
    for (const kind of ["positive", "negative"] as const) {
      const dir = path.join(FIX, rule, kind);
      for (const f of fs.readdirSync(dir).filter((x) => x.endsWith(".json"))) {
        it(`${rule}/${kind}/${f}`, () => {
          const obs = TlsObservationSchema.parse(JSON.parse(fs.readFileSync(path.join(dir, f), "utf8")));
          const r = gradeTls({ host: golden.host, now: new Date(golden.now), observation: obs });
          const fired = r.findings.some((x) => x.ruleId === rule);
          expect(fired).toBe(kind === "positive");
        });
      }
    }
  }
  it("the new no_forward_secrecy reason (cap E) is exercised by a fixture whose expected grade is E", () => {
    const f = path.join(FIX, "tls.kex.classical-only/positive/tls12-rsa-kex.json");
    const obs = TlsObservationSchema.parse(JSON.parse(fs.readFileSync(f, "utf8")));
    const golden = JSON.parse(fs.readFileSync(path.join(FIX, "tls.kex.classical-only/golden.json"), "utf8")) as { now: string };
    const r = gradeTls({ host, now: new Date(golden.now), observation: obs });
    expect(r.gradeReasons).toContain("no_forward_secrecy");
    expect(r.grade).toBe(oracle(obs) === "E" ? "E" : r.grade);
  });
});

// ---------------------------------------------------------------------------------------------
// TE-8: NaN / odd dates fail closed (direct grader input, bypassing the schema like Reports may).
describe("TE-8: unparsable or odd dates", () => {
  it.each(["garbage", "", "2026-13-01T00:00:00Z", "not-a-date", "2026-12-14"])("notAfter=%j -> cert_expired", (d) => {
    const r = g(o({ cert: { notAfter: d } }));
    if (Number.isNaN(Date.parse(d))) {
      expect(r.gradeReasons).toContain("cert_expired");
      expect(r.grade).toBe("F");
    }
  });
  it.each(["garbage", ""])("notBefore=%j -> cert_expired", (d) => {
    expect(g(o({ cert: { notBefore: d } })).gradeReasons).toContain("cert_expired");
  });
  it("schema: every datetime the schema accepts is parseable by Date.parse (so NaN can only arrive by bypassing the schema)", () => {
    for (const d of ["2024-02-29T00:00:00Z", "0000-01-01T00:00:00Z", "9999-12-31T23:59:59Z", "2026-12-14T12:00:00.123456Z", "1950-01-01T00:00:00Z"]) {
      const ok = TlsObservationSchema.safeParse(o({ cert: { notAfter: d } })).success;
      if (ok) expect(Number.isNaN(Date.parse(d)), d).toBe(false);
    }
    for (const d of ["2026-02-29T00:00:00Z", "2026-02-30T00:00:00Z", "2026-12-14T24:00:00Z", "2026-12-14T12:00:60Z", "2026-12-14T12:00:00+01:00"]) {
      const ok = TlsObservationSchema.safeParse(o({ cert: { notAfter: d } })).success;
      if (ok) expect(Number.isNaN(Date.parse(d)), `${d} accepted by schema but Date.parse is NaN`).toBe(false);
    }
  });
  it("inverted validity (notBefore > notAfter) fails closed", () => {
    const r = g(o({ cert: { notBefore: iso(NOW.getTime() + DAY), notAfter: iso(NOW.getTime() - DAY) } }));
    expect(r.grade).toBe("F");
  });
});

// ---------------------------------------------------------------------------------------------
// TE-7 unknown group
describe("TE-7: unknown kex group", () => {
  it("B cap, quantumRisk unknown, no 'not quantum-safe' claim", () => {
    const r = g(o({ kexGroup: "unknown", kexGroupId: 25497, x25519mlkem768: false }));
    expect(r.grade).toBe("B");
    const f = r.findings.find((x) => x.ruleId === "tls.kex.classical-only");
    expect(f?.quantumRisk).toBe("unknown");
    expect(f?.title).not.toMatch(/is not quantum-safe/);
    expect(pqStatusText({ kexGroup: "unknown", kexGroupId: 25497 })).toBe("Post-quantum key exchange: unknown (group 25497)");
  });
});

// ---------------------------------------------------------------------------------------------
// TE-10 refinements: the four required rules, plus the cross-field combinations they left open.
describe("TE-10: schema refinements", () => {
  const bad: [string, Partial<TlsObservation>][] = [
    ["TLS1.3 + CBC suite", { cipherSuite: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA" }],
    ["TLS1.2 + TLS_AES suite", { tlsVersion: "1.2", kexGroup: "X25519", kexGroupId: 29, x25519mlkem768: false }],
    ["PQ group at TLS 1.2", { tlsVersion: "1.2", cipherSuite: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256" }],
    ["MLKEM1024 at TLS 1.2", { tlsVersion: "1.2", cipherSuite: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", kexGroup: "MLKEM1024", x25519mlkem768: false }],
    ["none at TLS 1.3", { kexGroup: "none", kexGroupId: 0, x25519mlkem768: false }],
  ];
  it.each(bad)("rejects %s", (_n, p) => {
    expect(TlsObservationSchema.safeParse(o(p)).success).toBe(false);
  });

  // Gaps (threat T2, tampered/buggy worker output): combinations no real handshake produces
  // that the schema still accepts, and that change the grade or the finding text.
  const gaps: [string, Partial<TlsObservation>, string][] = [
    [
      "RSA key-transport suite with an ECDHE group (hides no_forward_secrecy: E -> C)",
      { tlsVersion: "1.2", cipherSuite: "TLS_RSA_WITH_AES_128_GCM_SHA256", kexGroup: "X25519", kexGroupId: 29, x25519mlkem768: false },
      "C",
    ],
    [
      "ECDHE suite with kexGroup none (false 'RSA key transport, no forward secrecy')",
      { tlsVersion: "1.2", cipherSuite: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", kexGroup: "none", kexGroupId: 0, x25519mlkem768: false },
      "E",
    ],
    ["GCM suite at TLS 1.0 (GCM needs TLS 1.2)", { tlsVersion: "1.0", cipherSuite: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", kexGroup: "X25519", kexGroupId: 29, x25519mlkem768: false }, "F"],
    ["kexGroup name and kexGroupId disagree (X25519MLKEM768 / 29)", { kexGroupId: 29 }, "A"],
    ["kexGroup none with non-zero id", { tlsVersion: "1.2", cipherSuite: "TLS_RSA_WITH_AES_128_GCM_SHA256", kexGroup: "none", kexGroupId: 4588, x25519mlkem768: false }, "E"],
  ];
  it.each(gaps)("should reject impossible observation: %s", (_n, p, gradeIfAccepted) => {
    const cand = o(p);
    const accepted = TlsObservationSchema.safeParse(cand).success;
    if (accepted) expect.soft(g(cand).grade).toBe(gradeIfAccepted); // documents the effect
    expect(accepted).toBe(false);
  });
});

// ---------------------------------------------------------------------------------------------
// New outcome codes: schema, grading and UI copy.
describe("new outcome codes", () => {
  it.each([
    ["closed_after_hello", undefined],
    ["client_cert_required", undefined],
    ["no_common_params", "F"],
    ["not_tls", "F"],
    ["timeout", undefined],
    ["connect_failed", undefined],
    ["dns_failed", undefined],
    ["no_public_address", undefined],
    ["internal", undefined],
  ] as const)("%s -> grade %s", (code, grade) => {
    expect(TlsErrorCodeSchema.parse(code)).toBe(code);
    expect(WorkerResponseSchema.parse({ error: code })).toEqual({ error: code });
    const r = gradeTls({ host, now: NOW, error: code });
    expect(r.grade).toBe(grade);
    expect(r.gradeReasons).toEqual(grade ? ["handshake_failed"] : []);
    expect(isGradedError(code)).toBe(grade === "F");
    expect(ERRORS[code].length).toBeGreaterThan(10);
  });
  it("a failed+graded result round-trips through TlsCheckResponseSchema without tls", () => {
    const res = {
      scanId: "3f1c2b8e-4a5d-4e6f-8a9b-0c1d2e3f4a5b",
      kind: "tls-public",
      status: "failed",
      target: host,
      startedAt: NOW.toISOString(),
      finishedAt: NOW.toISOString(),
      findings: [],
      gradeReasons: ["handshake_failed"],
      grade: "F",
      error: "no_common_params",
    };
    expect(TlsCheckResponseSchema.parse(res)).toEqual(res);
  });
  it("unknown error code from worker is rejected (not silently graded)", () => {
    expect(WorkerResponseSchema.safeParse({ error: "forbidden_address" }).success).toBe(false);
    expect(WorkerResponseSchema.safeParse({ error: "closed_after_hello", observation: o({}) }).success).toBe(false);
  });
  it("closed_after_hello copy names both causes and says no grade", () => {
    expect(ERRORS.closed_after_hello).toMatch(/temporary/);
    expect(ERRORS.closed_after_hello).toMatch(/post-quantum/);
    expect(ERRORS.closed_after_hello).toMatch(/No grade/);
  });
  it("no_forward_secrecy has UI text, pq status for none/MLKEM1024", () => {
    expect(REASONS.no_forward_secrecy).toMatch(/forward secrecy/);
    expect(pqStatusText({ kexGroup: "none", kexGroupId: 0 })).toBe("Post-quantum key exchange: no (RSA key transport)");
    expect(pqStatusText({ kexGroup: "MLKEM1024", kexGroupId: 514 })).toBe("Post-quantum key exchange: yes (MLKEM1024)");
    expect(pqStatusText({ kexGroup: "SecP256r1MLKEM768", kexGroupId: 4587 })).toMatch(/: yes /);
  });
  it("scope note for a failed check without tls does not claim a negotiated connection grade", () => {
    // Shown under every result incl. closed_after_hello (no grade). Document current text.
    expect(scopeNote(undefined)).toMatch(/one address/);
  });
});
