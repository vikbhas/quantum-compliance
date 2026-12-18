import { afterEach, describe, expect, it, vi } from "vitest";
import { jsonLog, redactFields, throttled } from "./log";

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

describe("I3: logger key denylist (checker-ui)", () => {
  it("drops email, token, ip and URL-bearing keys, whatever their case", () => {
    const spy = vi.spyOn(console, "log").mockImplementation(() => {});
    jsonLog("report_requested", {
      email: "alice@example.com",
      Email: "alice@example.com",
      to: "alice@example.com",
      token: "t".repeat(43),
      confirmToken: "c".repeat(43),
      shareToken: "s".repeat(22),
      ip: "203.0.113.9",
      clientIp: "203.0.113.9",
      confirmUrl: "https://q.example/report/confirm#t=x",
      shareUrl: "https://q.example/g/x",
      rcptRef: "0123456789abcdef",
      outcome: "sent",
    });
    const raw = String(spy.mock.calls[0]?.[0]);
    const line = JSON.parse(raw);
    expect(Object.keys(line).sort()).toEqual(["msg", "outcome", "rcptRef", "time"]);
    expect(raw).not.toMatch(/alice|203\.0\.113|confirm#t|ttttt/);
  });

  it("redactFields keeps allowed keys untouched", () => {
    expect(redactFields({ checkId: "c", host: "example.com", client: "abc", n: 1 })).toEqual({
      checkId: "c",
      host: "example.com",
      client: "abc",
      n: 1,
    });
  });
});
