// DA-tls-checker PoC: a FAILING test means the attack worked.
import { expect, it } from "vitest";
import { handleCreate, type TlsCheckDeps } from "../../../../apps/web/src/server/tls-check/handlers";
import { RateLimiter } from "../../../../apps/web/src/server/tls-check/rate-limit";
import { TlsCheckStore } from "../../../../apps/web/src/server/tls-check/store";
import { MemoryKv } from "../../../../apps/web/src/server/tls-check/testing";

const ORIGIN = "http://127.0.0.1:3100";
const NOW = new Date("2026-12-14T12:00:10Z");

it("13 concurrent requests must not lock every other visitor out of checking a host for the rest of the hour", async () => {
  const kv = new MemoryKv();
  let n = 0;
  const jobs: unknown[] = [];
  const deps: TlsCheckDeps = {
    store: new TlsCheckStore(kv),
    limiter: new RateLimiter(kv, () => NOW),
    queue: { depth: async () => 0, enqueue: async (j) => void jobs.push(j) },
    hmacKey: "h".repeat(64),
    trustedProxyHops: 1,
    appOrigin: ORIGIN,
    now: () => NOW,
    newId: () => `3f1c2b8e-4a5d-4e6f-8a9b-${String(++n).padStart(12, "0")}`,
    log: () => {},
  };
  const req = (ip: string) =>
    new Request(`${ORIGIN}/api/v1/tls-check`, {
      method: "POST",
      headers: { origin: ORIGIN, "content-type": "application/json", "x-forwarded-for": ip },
      body: JSON.stringify({ host: "victim-domain.eu" }),
    });
  // Attacker: 13 parallel requests from two addresses (well inside 10/min each).
  const burst = await Promise.all(
    Array.from({ length: 13 }, (_, i) => handleCreate(req(i < 7 ? "198.51.100.1" : "198.51.100.2"), deps)),
  );
  console.log("burst statuses", burst.map((r) => r.status).join(","), "jobs", jobs.length);
  // 5 minutes later the dedupe key has expired (simulated).
  await kv.del("tlscheck:host:victim-domain.eu");
  const victim = await handleCreate(req("203.0.113.50"), deps);
  console.log("legit visitor after dedupe expiry:", victim.status, await victim.text());
  expect(victim.status).toBe(202);
});
