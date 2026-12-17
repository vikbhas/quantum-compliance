import { describe, expect, it } from "vitest";
import type { TlsObservation } from "@quantumready/shared";
import { processTlsCheck, workerClient, type ConsumerDeps } from "./consumer";
import { TlsCheckStore } from "./store";
import { MemoryKv } from "./testing";

const checkId = "3f1c2b8e-4a5d-4e6f-8a9b-0c1d2e3f4a5b";
const NOW = new Date("2026-12-14T12:00:05Z");
const observation: TlsObservation = {
  tlsVersion: "1.3",
  cipherSuite: "TLS_AES_128_GCM_SHA256",
  kexGroup: "X25519MLKEM768",
  kexGroupId: 4588,
  x25519mlkem768: true,
  cert: {
    publicKeyAlgorithm: "ECDSA",
    keySizeBits: 256,
    signatureAlgorithm: "ECDSA-SHA256",
    notBefore: "2026-11-01T00:00:00Z",
    notAfter: "2027-02-01T00:00:00Z",
    chainValid: true,
    hostnameMatch: true,
  },
  resolvedFamily: "ipv4",
};

function setup(worker: ConsumerDeps["callWorker"]) {
  const kv = new MemoryKv();
  const logs: string[] = [];
  const store = new TlsCheckStore(kv);
  const deps: ConsumerDeps = { store, callWorker: worker, now: () => NOW, log: (e, f) => logs.push(JSON.stringify({ e, ...f })) };
  return { kv, store, deps, logs };
}

describe("processTlsCheck", () => {
  it("grades a PQ observation as A and stores a completed result (24 h TTL)", async () => {
    const { store, deps, kv } = setup(async () => ({ observation }));
    await store.saveResult({
      scanId: checkId,
      kind: "tls-public",
      status: "queued",
      target: "example.com",
      startedAt: "2026-12-14T12:00:00.000Z",
      findings: [],
      gradeReasons: [],
    });
    await processTlsCheck({ checkId, host: "example.com" }, deps);
    const r = await store.getResult(checkId);
    expect(r).toMatchObject({
      status: "completed",
      grade: "A",
      gradeReasons: [],
      startedAt: "2026-12-14T12:00:00.000Z",
      finishedAt: NOW.toISOString(),
      tls: observation,
    });
    expect(r?.findings.map((f) => f.ruleId)).toEqual(["tls.cert.quantum-vulnerable-key"]);
    expect(kv.ttls.get(`tlscheck:result:${checkId}`)).toBe(86_400);
  });

  it("grades with the job's finishedAt (injected clock)", async () => {
    const expiring = { ...observation, cert: { ...observation.cert, notAfter: "2026-12-16T00:00:00Z" } };
    const { store, deps } = setup(async () => ({ observation: expiring }));
    await processTlsCheck({ checkId, host: "example.com" }, deps);
    expect((await store.getResult(checkId))?.grade).toBe("D");
  });

  it("stores an operational error code without a grade", async () => {
    const { store, deps } = setup(async () => ({ error: "no_public_address" }));
    await processTlsCheck({ checkId, host: "example.com" }, deps);
    const r = await store.getResult(checkId);
    expect(r).toMatchObject({ status: "failed", error: "no_public_address", findings: [], gradeReasons: [] });
    expect(r?.grade).toBeUndefined();
    expect(r?.tls).toBeUndefined();
  });

  it("grades not_tls as F / handshake_failed", async () => {
    const { store, deps } = setup(async () => ({ error: "not_tls" }));
    await processTlsCheck({ checkId, host: "example.com" }, deps);
    expect(await store.getResult(checkId)).toMatchObject({ status: "failed", grade: "F", gradeReasons: ["handshake_failed"] });
  });

  it("SEC-tls-checker-27: stores cert_key_too_small as F / weak_key with one tls.cert.weak-key finding", async () => {
    const { store, deps } = setup(async () => ({ error: "cert_key_too_small" }));
    await processTlsCheck({ checkId, host: "example.com" }, deps);
    const r = await store.getResult(checkId);
    expect(r).toMatchObject({ status: "failed", error: "cert_key_too_small", grade: "F", gradeReasons: ["weak_key"] });
    expect(r?.tls).toBeUndefined();
    expect(r?.findings.map((f) => [f.ruleId, f.evidence])).toEqual([
      ["tls.cert.weak-key", "publicKeyAlgorithm=RSA keySizeBits<1024"],
    ]);
  });

  it.each([
    ["free text", { observation: { ...observation, subject: "CN=<script>" } }],
    ["unknown error", { error: "dial tcp 10.0.0.1:443: connection refused" }],
    ["wrong enum", { observation: { ...observation, kexGroup: "Kyber" } }],
    ["contradiction", { observation: { ...observation, x25519mlkem768: false } }],
    ["both", { observation, error: "timeout" }],
    ["null", null],
  ])("T2: rejects a malformed worker response (%s) as internal", async (_n, body) => {
    const { store, deps } = setup(async () => body);
    await processTlsCheck({ checkId, host: "example.com" }, deps);
    const r = await store.getResult(checkId);
    expect(r).toMatchObject({ status: "failed", error: "internal" });
    expect(JSON.stringify(r)).not.toContain("script");
    expect(JSON.stringify(r)).not.toContain("10.0.0.1");
  });

  it("maps a worker timeout to timeout and other failures to internal", async () => {
    const timeout = setup(async () => {
      throw new DOMException("t", "TimeoutError");
    });
    await processTlsCheck({ checkId, host: "example.com" }, timeout.deps);
    expect((await timeout.store.getResult(checkId))?.error).toBe("timeout");
    const boom = setup(async () => {
      throw new Error("ECONNREFUSED 127.0.0.1:8081");
    });
    await processTlsCheck({ checkId, host: "example.com" }, boom.deps);
    const r = await boom.store.getResult(checkId);
    expect(r?.error).toBe("internal");
    expect(boom.logs.join()).not.toContain("ECONNREFUSED");
  });

  it("ignores a job whose payload fails validation", async () => {
    let called = false;
    const { kv, deps, logs } = setup(async () => {
      called = true;
      return {};
    });
    await processTlsCheck({ checkId, host: "localhost" }, deps);
    await processTlsCheck({ checkId: "nope", host: "example.com" }, deps);
    expect(called).toBe(false);
    expect(kv.data.size).toBe(0);
    expect(logs.join()).toContain("invalid_job");
  });
});

describe("workerClient", () => {
  const url = "http://127.0.0.1:8081";
  const token = "t".repeat(40);

  it("POSTs the job with the bearer token, no redirects, and a timeout", async () => {
    let seen: { input: string; init: RequestInit } | undefined;
    const call = workerClient({
      url,
      token,
      fetch: async (input, init) => {
        seen = { input: String(input), init: init ?? {} };
        return new Response(JSON.stringify({ error: "timeout" }), { status: 200 });
      },
    });
    expect(await call({ checkId, host: "example.com" })).toEqual({ error: "timeout" });
    expect(seen?.input).toBe("http://127.0.0.1:8081/v1/check");
    expect(seen?.init.method).toBe("POST");
    expect(seen?.init.redirect).toBe("error");
    expect(seen?.init.signal).toBeInstanceOf(AbortSignal);
    const headers = new Headers(seen?.init.headers);
    expect(headers.get("authorization")).toBe(`Bearer ${token}`);
    expect(headers.get("content-type")).toBe("application/json");
    expect(JSON.parse(String(seen?.init.body))).toEqual({ checkId, host: "example.com" });
  });

  it("throws on a non-200 status or an oversized body", async () => {
    const bad = workerClient({ url, token, fetch: async () => new Response("no", { status: 401 }) });
    await expect(bad({ checkId, host: "example.com" })).rejects.toThrow(/401/);
    const huge = workerClient({ url, token, fetch: async () => new Response("x".repeat(70_000), { status: 200 }) });
    await expect(huge({ checkId, host: "example.com" })).rejects.toThrow(/too large/);
  });

  it("aborts after the timeout", async () => {
    const slow = workerClient({
      url,
      token,
      timeoutMs: 20,
      fetch: (_i, init) =>
        new Promise((_r, reject) => init?.signal?.addEventListener("abort", () => reject(init.signal?.reason))),
    });
    await expect(slow({ checkId, host: "example.com" })).rejects.toMatchObject({ name: "TimeoutError" });
  });
});
