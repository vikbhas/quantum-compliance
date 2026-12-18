import { afterEach, describe, expect, it, vi } from "vitest";
import type { SharedGradeLookup } from "@/server/checker-ui/handlers";

const state = vi.hoisted(() => ({ enabled: false, lookups: 0 }));
vi.mock("@/server/checker-ui/deps", () => ({
  shareLinksEnabled: () => state.enabled,
  getCheckerUiDeps: async () => {
    state.lookups++;
    return {}; // a wired deps object; loadSharedGrade is mocked below
  },
}));
vi.mock("@/server/checker-ui/handlers", () => ({
  loadSharedGrade: async (): Promise<SharedGradeLookup> => ({ kind: "rate_limited" }),
}));
vi.mock("next/headers", () => ({ headers: async () => new Headers() }));
vi.mock("next/navigation", () => ({
  notFound: () => {
    throw new Error("NEXT_NOT_FOUND");
  },
}));

const { lookupShare } = await import("./lookup");
const { default: Image } = await import("./opengraph-image");
const { default: SharedGradePage } = await import("./page");

const TOKEN = "A".repeat(22);
const params = Promise.resolve({ token: TOKEN });

afterEach(() => {
  state.lookups = 0;
});

describe("F-1 (DA-checker-ui-r2-1): /g/* and its OG image with SHARE_LINKS=disabled", () => {
  it("lookupShare answers not_found without wiring checker-ui", async () => {
    state.enabled = false;
    expect(await lookupShare(TOKEN)).toEqual({ kind: "not_found" });
    expect(state.lookups).toBe(0);
  });

  it("the /g page answers the normal 404 (notFound())", async () => {
    state.enabled = false;
    await expect(SharedGradePage({ params })).rejects.toThrow("NEXT_NOT_FOUND");
    expect(state.lookups).toBe(0);
  });

  it("the OG image route answers 404", async () => {
    state.enabled = false;
    const res = await Image({ params });
    expect(res.status).toBe(404);
    expect(res.headers.get("cache-control")).toBe("no-store");
    expect(state.lookups).toBe(0);
  });

  it("control: with SHARE_LINKS=enabled the lookup runs (here: rate limited -> 429)", async () => {
    state.enabled = true;
    expect(await lookupShare(TOKEN)).toEqual({ kind: "rate_limited" });
    expect((await Image({ params })).status).toBe(429);
    expect(state.lookups).toBe(2);
  });
});
