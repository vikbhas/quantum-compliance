import { describe, expect, it } from "vitest";
import { MAX_QUEUE_DEPTH, QUEUE_NAME, bullTlsQueue } from "./queue";

describe("bullTlsQueue", () => {
  it("adds jobs with the checkId as jobId, one attempt, and no retained job data", async () => {
    const added: unknown[][] = [];
    const q = bullTlsQueue({
      add: async (...a: unknown[]) => {
        added.push(a);
        return {};
      },
      getJobCounts: async () => ({ waiting: 3, active: 2, delayed: 1, prioritized: 1 }),
    });
    await q.enqueue({ checkId: "3f1c2b8e-4a5d-4e6f-8a9b-0c1d2e3f4a5b", host: "example.com" });
    expect(added[0]).toEqual([
      QUEUE_NAME,
      { checkId: "3f1c2b8e-4a5d-4e6f-8a9b-0c1d2e3f4a5b", host: "example.com" },
      { jobId: "3f1c2b8e-4a5d-4e6f-8a9b-0c1d2e3f4a5b", attempts: 1, removeOnComplete: true, removeOnFail: true },
    ]);
    expect(await q.depth()).toBe(7);
    expect(MAX_QUEUE_DEPTH).toBe(500);
    expect(QUEUE_NAME).toBe("tls-check");
  });

  it("treats missing counts as zero", async () => {
    const q = bullTlsQueue({ add: async () => ({}), getJobCounts: async () => ({}) });
    expect(await q.depth()).toBe(0);
  });
});
