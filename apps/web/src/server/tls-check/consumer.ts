import {
  TlsCheckJobSchema,
  WorkerResponseSchema,
  gradeTls,
  type TlsCheckJob,
  type TlsCheckResponse,
  type TlsErrorCode,
} from "@quantumready/shared";
import type { Logger } from "./log";
import type { TlsCheckStore } from "./store";

/** Plan §2: consumer -> worker call timeout (worker budget is 10 s). */
export const WORKER_TIMEOUT_MS = 12_000;
const MAX_WORKER_RESPONSE_BYTES = 64 * 1024;

export interface ConsumerDeps {
  store: TlsCheckStore;
  callWorker: (job: TlsCheckJob) => Promise<unknown>;
  now: () => Date;
  log: Logger;
}

function isTimeout(e: unknown): boolean {
  return e instanceof Error && (e.name === "TimeoutError" || e.name === "AbortError");
}

/**
 * Processes one `tls-check` job: call the Go worker, zod-parse its answer (enums only, T2),
 * grade it in TS with the job's finishedAt, store the result for 24 h. Never throws for an
 * expected failure, so BullMQ never retries (one handshake per check).
 */
export async function processTlsCheck(data: unknown, deps: ConsumerDeps): Promise<void> {
  const job = TlsCheckJobSchema.safeParse(data);
  if (!job.success) {
    deps.log("tls_check_done", { outcome: "invalid_job" });
    return;
  }
  const { checkId, host } = job.data;
  const started = Date.now();
  const existing = await deps.store.getResult(checkId);
  const startedAt = existing?.startedAt ?? deps.now().toISOString();

  let observation;
  let error: TlsErrorCode | undefined;
  try {
    const parsed = WorkerResponseSchema.safeParse(await deps.callWorker(job.data));
    if (!parsed.success) error = "internal";
    else if ("observation" in parsed.data) observation = parsed.data.observation;
    else error = parsed.data.error;
  } catch (e) {
    error = isTimeout(e) ? "timeout" : "internal";
  }

  const finished = deps.now();
  const graded = observation
    ? gradeTls({ host, now: finished, observation })
    : gradeTls({ host, now: finished, error: error ?? "internal" });
  const result: TlsCheckResponse = {
    scanId: checkId,
    kind: "tls-public",
    status: observation ? "completed" : "failed",
    target: host,
    startedAt,
    finishedAt: finished.toISOString(),
    findings: graded.findings,
    gradeReasons: graded.gradeReasons,
    ...(graded.grade ? { grade: graded.grade } : {}),
    ...(observation ? { tls: observation } : { error: error ?? "internal" }),
  };
  await deps.store.saveResult(result);
  deps.log("tls_check_done", {
    checkId,
    host,
    outcome: observation ? "completed" : (error ?? "internal"),
    grade: graded.grade,
    durationMs: Date.now() - started,
  });
}

type FetchLike = (input: string, init?: RequestInit) => Promise<Response>;

/** HTTP client for the Go worker's POST /v1/check (bearer token, no redirects, timeout, size cap). */
export function workerClient(opts: { url: string; token: string; timeoutMs?: number; fetch?: FetchLike }) {
  const doFetch: FetchLike = opts.fetch ?? ((i, init) => fetch(i, init));
  const endpoint = new URL("/v1/check", opts.url).toString();
  return async (job: TlsCheckJob): Promise<unknown> => {
    const res = await doFetch(endpoint, {
      method: "POST",
      headers: { Authorization: `Bearer ${opts.token}`, "Content-Type": "application/json" },
      body: JSON.stringify({ checkId: job.checkId, host: job.host }),
      redirect: "error",
      signal: AbortSignal.timeout(opts.timeoutMs ?? WORKER_TIMEOUT_MS),
    });
    if (res.status !== 200) throw new Error(`worker status ${res.status}`);
    const text = await res.text();
    if (text.length > MAX_WORKER_RESPONSE_BYTES) throw new Error("worker response too large");
    return JSON.parse(text);
  };
}
