import { afterEach, describe, expect, it, vi } from "vitest";
import { jsonLog, throttled } from "./log";

afterEach(() => vi.restoreAllMocks());

describe("jsonLog", () => {
  it("writes one JSON line with time, msg and the given fields only", () => {
    const spy = vi.spyOn(console, "log").mockImplementation(() => {});
    jsonLog("tls_check_done", { checkId: "c", host: "example.com", outcome: "completed", durationMs: 5 });
    expect(spy).toHaveBeenCalledTimes(1);
    const line = JSON.parse(String(spy.mock.calls[0]?.[0]));
    expect(Object.keys(line).sort()).toEqual(["checkId", "durationMs", "host", "msg", "outcome", "time"]);
    expect(line.msg).toBe("tls_check_done");
  });
});

describe("throttled (SEC-tls-checker-1 warning)", () => {
  it("emits at most one event per interval", () => {
    const out: string[] = [];
    let t = 0;
    const warn = throttled((e) => out.push(e), 60_000, () => t);
    warn("a", {});
    warn("b", {});
    t = 59_999;
    warn("c", {});
    t = 60_000;
    warn("d", {});
    expect(out).toEqual(["a", "d"]);
  });

  it("defaults to the wall clock", () => {
    const out: string[] = [];
    const warn = throttled((e) => out.push(e), 60_000);
    warn("a", {});
    warn("b", {});
    expect(out).toEqual(["a"]);
  });
});
