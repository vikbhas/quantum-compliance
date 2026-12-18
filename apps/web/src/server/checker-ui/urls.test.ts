import { describe, expect, it } from "vitest";
import { confirmUrl, shareUrl } from "./urls";

const ORIGIN = "https://quantumready.example";
const SHARE = "A".repeat(22);
const CONFIRM = "b".repeat(43);

describe("absolute URLs come only from APP_ORIGIN (T6)", () => {
  it("share URL is a path token", () => {
    expect(shareUrl(ORIGIN, SHARE)).toBe(`${ORIGIN}/g/${SHARE}`);
  });

  it("confirm tokens live in the fragment (I2)", () => {
    expect(confirmUrl(ORIGIN, CONFIRM)).toBe(`${ORIGIN}/report/confirm#t=${CONFIRM}`);
    const u = new URL(confirmUrl(ORIGIN, CONFIRM));
    expect(u.search).toBe("");
    expect(u.pathname).toBe("/report/confirm");
  });

  it("refuses malformed tokens and non-origin bases", () => {
    expect(() => shareUrl(ORIGIN, "../../x")).toThrow();
    expect(() => confirmUrl(ORIGIN, "short")).toThrow();
    expect(() => confirmUrl(ORIGIN, `${CONFIRM}&next=x`)).toThrow();
    expect(() => shareUrl("https://q.example/path", SHARE)).toThrow();
    expect(() => shareUrl("javascript:alert(1)", SHARE)).toThrow();
    expect(() => shareUrl("https://user@q.example", SHARE)).toThrow();
  });

  it("the signature has no request input: no Host or X-Forwarded-Host can reach it", () => {
    expect(shareUrl.length).toBe(2);
    expect(confirmUrl.length).toBe(2);
  });
});
