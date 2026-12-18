/**
 * Result-page polling schedule (checker-ui plan §2; closes D-7 and the UI side of D-18).
 * Pure, so it is unit-tested; check-result.tsx only follows it.
 */

export const POLL_BUDGET_MS = 30_000;
const FIRST_MS = 500;
const CAP_MS = 4000;

/** Delays before each poll after the first: 0.5, 1, 2, 4, 4, ... s while the total stays <= 30 s. */
export function pollDelays(): number[] {
  const out: number[] = [];
  let total = 0;
  for (let d = FIRST_MS; total + d <= POLL_BUDGET_MS; d = Math.min(d * 2, CAP_MS)) {
    out.push(d);
    total += d;
  }
  return out;
}

const DELAYS = pollDelays();

/** Delay before poll number `attempt + 1`, or null when the 30 s budget is spent. */
export function nextPollDelay(attempt: number): number | null {
  if (attempt < 0 || attempt >= DELAYS.length) return null;
  return DELAYS[attempt] ?? null;
}

/**
 * D-18: right after POST a result can briefly be missing (a claim race releases a dead
 * checkId). A 404 is retried 3 times, 1 s apart, before "not found" is shown.
 */
export const NOT_FOUND_RETRY_DELAYS_MS: readonly number[] = [1000, 1000, 1000];
