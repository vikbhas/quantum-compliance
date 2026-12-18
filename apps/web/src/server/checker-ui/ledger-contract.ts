import { randomUUID } from "node:crypto";
import { describe, expect, it } from "vitest";
import { GLOBAL_EMAILS_PER_DAY, P_RCPT, type LedgerKeys, type SendLedger } from "./recipient-ledger";

/**
 * One behavioural contract for the P-RCPT send ledger, run against the memory fake (unit) and
 * the Redis script (integration), so handler tests cannot drift from the real script.
 * Test helper; excluded from coverage.
 */
export interface LedgerHarness {
  ledger: SendLedger;
  /** Sets the global counter of a day key (to simulate a spent ceiling). */
  setGlobal(key: string, value: number): Promise<void>;
  getGlobal(key: string): Promise<number>;
}

const T0 = Date.parse("2026-12-16T23:59:00Z");
const MIN = 60_000;
const DAY = 24 * 60 * MIN;

function keys(): LedgerKeys {
  const id = randomUUID();
  return { global: `qr_int:global:${id}`, unconfirmed: `qr_int:u:${id}`, all: `qr_int:a:${id}` };
}

export function ledgerContract(name: string, make: () => Promise<LedgerHarness>) {
  describe(`send ledger contract (P-RCPT): ${name}`, () => {
    it("2 unconfirmed sends in any 7 days, across a calendar boundary (sliding window, RT-2/TE-1)", async () => {
      const h = await make();
      const k = keys();
      expect(await h.ledger.reserve(k, "r1", T0)).toBe("reserved");
      expect(await h.ledger.reserve(k, "r2", T0 + MIN)).toBe("reserved");
      expect(await h.ledger.reserve(k, "r3", T0 + 2 * MIN)).toBe("recipient_capped");
      expect(await h.ledger.reserve(k, "r4", T0 + 7 * DAY - MIN)).toBe("recipient_capped");
      // Exactly 7 days after the first send it leaves the window.
      expect(await h.ledger.reserve(k, "r5", T0 + 7 * DAY)).toBe("reserved");
      expect(await h.getGlobal(k.global)).toBe(3);
    });

    it("a confirmed send stops counting toward the unconfirmed cap, but counts toward the backstop of 6", async () => {
      const h = await make();
      const k = keys();
      for (let i = 0; i < P_RCPT.totalCap; i++) {
        expect(await h.ledger.reserve(k, `c${i}`, T0 + i * MIN), `send ${i + 1}`).toBe("reserved");
        await h.ledger.confirmed(k.unconfirmed, `c${i}`);
      }
      expect(await h.ledger.reserve(k, "c7", T0 + 10 * MIN)).toBe("recipient_capped");
      expect(await h.ledger.reserve(k, "c8", T0 + 7 * DAY)).toBe("reserved");
    });

    it("release restores both sets and the global count; releasing twice is a no-op", async () => {
      const h = await make();
      const k = keys();
      expect(await h.ledger.reserve(k, "a", T0)).toBe("reserved");
      expect(await h.ledger.reserve(k, "b", T0)).toBe("reserved");
      await h.ledger.release(k, "a");
      await h.ledger.release(k, "a");
      expect(await h.getGlobal(k.global)).toBe(1);
      expect(await h.ledger.reserve(k, "c", T0)).toBe("reserved");
      expect(await h.ledger.reserve(k, "d", T0)).toBe("recipient_capped");
    });

    it("the global ceiling is checked first and nothing is touched when it is reached", async () => {
      const h = await make();
      const k = keys();
      await h.setGlobal(k.global, GLOBAL_EMAILS_PER_DAY);
      expect(await h.ledger.reserve(k, "x", T0)).toBe("global_full");
      expect(await h.getGlobal(k.global)).toBe(GLOBAL_EMAILS_PER_DAY);
      const fresh = { ...k, global: `${k.global}:next-day` };
      expect(await h.ledger.reserve(fresh, "y", T0)).toBe("reserved");
      expect(await h.ledger.reserve(fresh, "z", T0)).toBe("reserved");
    });

    it("concurrent reservations never exceed the cap", async () => {
      const h = await make();
      const k = keys();
      const out = await Promise.all(Array.from({ length: 20 }, (_, i) => h.ledger.reserve(k, `p${i}`, T0)));
      expect(out.filter((o) => o === "reserved")).toHaveLength(P_RCPT.unconfirmedCap);
      expect(await h.getGlobal(k.global)).toBe(P_RCPT.unconfirmedCap);
    });
  });
}
