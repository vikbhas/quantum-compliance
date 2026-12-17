import { describe, expect, it } from "vitest";
import type { TlsCheckResponse } from "@quantumready/shared";
import { DEDUPE_TTL_SECONDS, RESULT_TTL_SECONDS, TlsCheckStore, redisKv } from "./store";
import { MemoryKv } from "./testing";

const id = "3f1c2b8e-4a5d-4e6f-8a9b-0c1d2e3f4a5b";
const queued: TlsCheckResponse = {
  scanId: id,
  kind: "tls-public",
  status: "queued",
  target: "example.com",
  startedAt: "2026-12-14T12:00:00.000Z",
  findings: [],
  gradeReasons: [],
};

describe("TlsCheckStore", () => {
  it("TTLs: result 24 h, dedupe 5 min", () => {
    expect(RESULT_TTL_SECONDS).toBe(86_400);
    expect(DEDUPE_TTL_SECONDS).toBe(300);
  });

  it("saves and reads a result with a 24 h TTL", async () => {
    const kv = new MemoryKv();
    const store = new TlsCheckStore(kv);
    await store.saveResult(queued);
    expect(kv.ttls.get(`tlscheck:result:${id}`)).toBe(86_400);
    expect(await store.getResult(id)).toEqual(queued);
    expect(await store.getResult("3f1c2b8e-4a5d-4e6f-8a9b-000000000000")).toBeNull();
  });

  it("refuses to save an invalid result", async () => {
    const store = new TlsCheckStore(new MemoryKv());
    await expect(store.saveResult({ ...queued, error: "raw text" } as unknown as TlsCheckResponse)).rejects.toThrow();
  });

  it("treats corrupt stored data as missing (no tampered output reaches the UI)", async () => {
    const kv = new MemoryKv();
    await kv.setEx(`tlscheck:result:${id}`, "{not json", 10);
    expect(await new TlsCheckStore(kv).getResult(id)).toBeNull();
    await kv.setEx(`tlscheck:result:${id}`, JSON.stringify({ ...queued, kind: "repo" }), 10);
    expect(await new TlsCheckStore(kv).getResult(id)).toBeNull();
  });

  it("dedupe: claim, find, release with a 5 min TTL", async () => {
    const kv = new MemoryKv();
    const store = new TlsCheckStore(kv);
    expect(await store.findRecent("example.com")).toBeNull();
    expect(await store.claimHost("example.com", id)).toBeNull();
    expect(kv.ttls.get("tlscheck:host:example.com")).toBe(300);
    expect(await store.findRecent("example.com")).toBe(id);
    expect(await store.claimHost("example.com", "other")).toBe(id);
    await store.releaseHost("example.com");
    expect(await store.findRecent("example.com")).toBeNull();
  });
});

describe("redisKv", () => {
  it("maps onto Redis commands", async () => {
    const calls: unknown[][] = [];
    const multi = {
      incr: (...a: unknown[]) => (calls.push(["incr", ...a]), multi),
      expire: (...a: unknown[]) => (calls.push(["expire", ...a]), multi),
      exec: async (): Promise<[Error | null, unknown][]> => [
        [null, 3],
        [null, 1],
      ],
    };
    const fake = {
      get: async (k: string) => (calls.push(["get", k]), "v"),
      set: async (...a: unknown[]) => (calls.push(["set", ...a]), a.includes("NX") ? null : "OK"),
      del: async (k: string) => (calls.push(["del", k]), 1),
      multi: () => multi,
    };
    const kv = redisKv(fake);
    expect(await kv.get("a")).toBe("v");
    await kv.setEx("a", "1", 10);
    expect(await kv.setNxEx("b", "1", 20)).toBe(false);
    expect(await kv.incrEx("c", 60)).toBe(3);
    await kv.del("a");
    expect(calls).toEqual([
      ["get", "a"],
      ["set", "a", "1", "EX", 10],
      ["set", "b", "1", "EX", 20, "NX"],
      ["incr", "c"],
      ["expire", "c", 60, "NX"],
      ["del", "a"],
    ]);
  });

  it("throws when MULTI fails", async () => {
    const multi = { incr: () => multi, expire: () => multi, exec: async () => null };
    const kv = redisKv({ get: async () => null, set: async () => null, del: async () => 0, multi: () => multi });
    await expect(kv.incrEx("c", 1)).rejects.toThrow();
    const multi2 = { incr: () => multi2, expire: () => multi2, exec: async (): Promise<[Error | null, unknown][]> => [[new Error("x"), null]] };
    const kv2 = redisKv({ get: async () => null, set: async () => null, del: async () => 0, multi: () => multi2 });
    await expect(kv2.incrEx("c", 1)).rejects.toThrow();
  });
});
