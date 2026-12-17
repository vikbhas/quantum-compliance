import type { TlsCheckJob } from "@quantumready/shared";

export const QUEUE_NAME = "tls-check";
/** Plan §5.7: global queue depth cap; above it the API answers 503 busy. */
export const MAX_QUEUE_DEPTH = 500;
/** Plan §5.7: consumer concurrency. */
export const CONSUMER_CONCURRENCY = 8;

export interface TlsQueue {
  depth(): Promise<number>;
  enqueue(job: TlsCheckJob): Promise<void>;
}

/** Structural subset of bullmq.Queue. */
export interface BullQueueLike {
  add(name: string, data: unknown, opts: Record<string, unknown>): Promise<unknown>;
  getJobCounts(...types: string[]): Promise<Record<string, number | undefined>>;
}

export function bullTlsQueue(q: BullQueueLike): TlsQueue {
  return {
    async depth() {
      const c = await q.getJobCounts("waiting", "active", "delayed", "prioritized");
      return (c.waiting ?? 0) + (c.active ?? 0) + (c.delayed ?? 0) + (c.prioritized ?? 0);
    },
    async enqueue(job) {
      // jobId = checkId (idempotent); one attempt (one handshake per check); job data
      // (host) is not retained in Redis after the job finishes.
      await q.add(QUEUE_NAME, job, { jobId: job.checkId, attempts: 1, removeOnComplete: true, removeOnFail: true });
    },
  };
}
