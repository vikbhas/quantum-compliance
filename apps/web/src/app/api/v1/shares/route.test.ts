import { afterEach, describe, expect, it, vi } from "vitest";

const deps = vi.hoisted(() => ({ enabled: false, withCheckerUi: vi.fn(async () => new Response(null, { status: 201 })) }));
vi.mock("@/server/checker-ui/deps", () => ({
  shareLinksEnabled: () => deps.enabled,
  withCheckerUi: deps.withCheckerUi,
}));

const { POST } = await import("./route");

afterEach(() => deps.withCheckerUi.mockClear());

const req = () =>
  new Request("http://127.0.0.1:3100/api/v1/shares", {
    method: "POST",
    headers: { origin: "http://127.0.0.1:3100", "content-type": "application/json" },
    body: JSON.stringify({ checkId: "0b8f4f3e-1c2d-4e5f-9a0b-0000000000a1" }),
  });

describe("F-1 (DA-checker-ui-r2-1): POST /api/v1/shares with SHARE_LINKS=disabled", () => {
  it("answers 503 share_disabled without wiring checker-ui (no DB or Redis needed)", async () => {
    deps.enabled = false;
    const res = await POST(req());
    expect(res.status).toBe(503);
    expect(await res.json()).toEqual({ error: "share_disabled" });
    expect(res.headers.get("cache-control")).toBe("no-store");
    expect(deps.withCheckerUi).not.toHaveBeenCalled();
  });

  it("control: with SHARE_LINKS=enabled the handler runs", async () => {
    deps.enabled = true;
    expect((await POST(req())).status).toBe(201);
    expect(deps.withCheckerUi).toHaveBeenCalledTimes(1);
  });
});
