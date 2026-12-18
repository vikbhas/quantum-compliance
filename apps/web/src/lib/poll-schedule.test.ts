import { describe, expect, it } from "vitest";
import { NOT_FOUND_RETRY_DELAYS_MS, POLL_BUDGET_MS, nextPollDelay, pollDelays } from "./poll-schedule";

describe("D-7: exponential polling backoff", () => {
  it("0.5 -> 1 -> 2 -> 4 s, then capped at 4 s", () => {
    expect(pollDelays().slice(0, 6)).toEqual([500, 1000, 2000, 4000, 4000, 4000]);
  });

  it("stops after 30 s in total", () => {
    const d = pollDelays();
    const total = d.reduce((a, b) => a + b, 0);
    expect(POLL_BUDGET_MS).toBe(30_000);
    expect(total).toBeLessThanOrEqual(30_000);
    expect(total + 4000).toBeGreaterThan(30_000);
    // Far fewer requests than the old fixed 20 x 1 s.
    expect(d.length).toBeLessThan(12);
  });

  it("nextPollDelay returns null once the budget is spent", () => {
    const d = pollDelays();
    d.forEach((ms, i) => expect(nextPollDelay(i)).toBe(ms));
    expect(nextPollDelay(d.length)).toBeNull();
    expect(nextPollDelay(-1)).toBeNull();
  });
});

describe("D-18 (UI side): a 404 is retried briefly", () => {
  it("3 retries over 3 s", () => {
    expect(NOT_FOUND_RETRY_DELAYS_MS).toEqual([1000, 1000, 1000]);
    expect(NOT_FOUND_RETRY_DELAYS_MS.reduce((a, b) => a + b, 0)).toBe(3000);
  });
});
