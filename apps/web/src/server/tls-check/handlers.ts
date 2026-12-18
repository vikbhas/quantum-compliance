import { TlsCheckRequestSchema } from "@quantumready/shared";
import { z } from "zod";
import { clientIp } from "./client-ip";
import type { Logger } from "./log";
import { MAX_QUEUE_DEPTH, type TlsQueue } from "./queue";
import { clientKey, logClientKey, type LimitResult, type RateLimiter } from "./rate-limit";
import type { TlsCheckStore } from "./store";

/** Plan §3: request bodies are tiny JSON objects. */
export const MAX_BODY_BYTES = 1024;

export interface TlsCheckDeps {
  store: TlsCheckStore;
  limiter: RateLimiter;
  queue: TlsQueue;
  hmacKey: string;
  trustedProxyHops: number;
  /** Exact origin (scheme://host[:port]) that may POST. */
  appOrigin: string;
  now: () => Date;
  newId: () => string;
  log: Logger;
  /** Rate-limited logger for operational warnings (see log.ts `throttled`). */
  warn: Logger;
}

const BASE_HEADERS = { "Cache-Control": "no-store", "X-Robots-Tag": "noindex" };

function reply(status: number, body: unknown, headers: Record<string, string> = {}): Response {
  return Response.json(body, { status, headers: { ...BASE_HEADERS, ...headers } });
}

const busy = () => reply(503, { error: "busy" });
const limited = (l: Extract<LimitResult, { ok: false }>) =>
  reply(429, { error: "rate_limited", retryAfterSeconds: l.retryAfterSeconds }, { "Retry-After": String(l.retryAfterSeconds) });
const invalidHost = () => reply(400, { error: "invalid_host" });

/** Reads at most `limit` bytes; null if the body is larger. */
export async function readCapped(req: Request, limit: number): Promise<string | null> {
  const declared = Number(req.headers.get("content-length") ?? "0");
  if (declared > limit) return null;
  if (!req.body) return "";
  const reader = req.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > limit) {
      await reader.cancel();
      return null;
    }
    chunks.push(value);
  }
  return new TextDecoder().decode(Buffer.concat(chunks));
}

/** POST /api/v1/tls-check */
export async function handleCreate(req: Request, deps: TlsCheckDeps): Promise<Response> {
  // CSRF / cross-site abuse: same-origin browsers only. A missing Origin is rejected.
  if (req.headers.get("origin") !== deps.appOrigin) return reply(403, { error: "forbidden_origin" });

  try {
    const now = deps.now();
    // Limit before parsing, so junk requests are throttled too.
    const ip = clientIp(req.headers, deps.trustedProxyHops);
    // R1 (SEC-tls-checker-6): a truncated, daily-rotating HMAC of the client identity; never an IP.
    let client: string;
    if (ip === null) {
      // SEC-tls-checker-1: no shared per-client bucket; a separate, much higher global ceiling.
      client = "unidentified";
      if (deps.trustedProxyHops > 0) {
        deps.warn("tls_check_client_ip_missing", { outcome: "no_client_ip", trustedProxyHops: deps.trustedProxyHops });
      }
      const ceiling = await deps.limiter.checkUnidentified();
      if (!ceiling.ok) {
        deps.log("tls_check_rejected", { client, outcome: "unidentified_rate_limited" });
        return limited(ceiling);
      }
    } else {
      const key = clientKey(ip, deps.hmacKey, now);
      client = logClientKey(key);
      const clientLimit = await deps.limiter.checkClient(key);
      if (!clientLimit.ok) {
        deps.log("tls_check_rejected", { client, outcome: "client_rate_limited" });
        return limited(clientLimit);
      }
    }

    const type = (req.headers.get("content-type") ?? "").split(";")[0]?.trim().toLowerCase();
    if (type !== "application/json") return invalidHost();
    const raw = await readCapped(req, MAX_BODY_BYTES);
    if (raw === null) return invalidHost();
    let body: unknown;
    try {
      body = JSON.parse(raw);
    } catch {
      return invalidHost();
    }
    const parsed = TlsCheckRequestSchema.safeParse(body);
    if (!parsed.success) {
      deps.log("tls_check_rejected", { client, outcome: "invalid_host" });
      return invalidHost();
    }
    const host = parsed.data.host;

    // Dedupe (anti-amplification): a check of this host in the last 5 minutes is reused.
    const recent = await deps.store.findRecent(host);
    if (recent) {
      deps.log("tls_check_deduped", { checkId: recent, host, client, outcome: "deduped" });
      return reply(202, { checkId: recent, status: "queued" });
    }
    if ((await deps.queue.depth()) >= MAX_QUEUE_DEPTH) {
      deps.log("tls_check_rejected", { host, client, outcome: "busy" });
      return busy();
    }

    const checkId = deps.newId();
    const winner = await deps.store.claimHost(host, checkId);
    if (winner) {
      deps.log("tls_check_deduped", { checkId: winner, host, client, outcome: "deduped" });
      return reply(202, { checkId: winner, status: "queued" });
    }
    // DA-tls-checker-6: count jobs, not requests. Only the claimHost winner is counted; if it
    // exceeds the per-host cap, the claim is released so the host is not locked for 5 minutes.
    const hostLimit = await deps.limiter.checkHost(host);
    if (!hostLimit.ok) {
      await deps.store.releaseHost(host);
      deps.log("tls_check_rejected", { host, client, outcome: "host_rate_limited" });
      return limited(hostLimit);
    }
    await deps.store.saveResult({
      scanId: checkId,
      kind: "tls-public",
      status: "queued",
      target: host,
      startedAt: now.toISOString(),
      findings: [],
      gradeReasons: [],
    });
    try {
      await deps.queue.enqueue({ checkId, host });
    } catch {
      await deps.store.releaseHost(host);
      await deps.store.deleteResult(checkId);
      deps.log("tls_check_rejected", { checkId, host, client, outcome: "enqueue_failed" });
      return busy();
    }
    deps.log("tls_check_queued", { checkId, host, client, outcome: "queued" });
    return reply(202, { checkId, status: "queued" });
  } catch {
    // Redis unavailable or similar: generic, no stack or message in the response.
    deps.log("tls_check_error", { outcome: "busy" });
    return busy();
  }
}

const CheckIdSchema = z.uuid();

/** GET /api/v1/tls-check/{checkId} */
export async function handleGet(checkId: string, deps: TlsCheckDeps): Promise<Response> {
  if (!CheckIdSchema.safeParse(checkId).success) return reply(404, { error: "not_found" });
  try {
    const result = await deps.store.getResult(checkId);
    if (!result) return reply(404, { error: "not_found" });
    return reply(200, result);
  } catch {
    return busy();
  }
}
