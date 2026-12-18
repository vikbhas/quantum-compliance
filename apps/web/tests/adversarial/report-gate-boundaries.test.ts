import { normalizeHost } from "@quantumready/shared";
import { describe, expect, it } from "vitest";
import { handleConfirm, handleCreateShare, handleReportRequest, MAX_BODY_BYTES } from "@/server/checker-ui/handlers";
import { CHECK, harness, post, reportBody } from "./helpers";

/**
 * Adversarial boundary inputs from the round-1 test-engineer review that are not (yet) in the
 * normal suite. The P-RCPT proofs (TE-1/2/3) moved to src/server/checker-ui/recipient-policy.test.ts
 * in round 2.
 */
describe("boundary inputs on every POST", () => {
  const routes = [
    ["shares", handleCreateShare, { checkId: CHECK }, 400],
    ["report-requests", handleReportRequest, reportBody("a@example.com"), 400],
    ["confirm", handleConfirm, { token: "a".repeat(43) }, 404],
  ] as const;

  it.each(routes)("%s: empty body, JSON null, array, number, 2 KiB + 1 and deep nesting never 5xx", async (_n, handler, _body, bad) => {
    for (const raw of ["", "null", "[]", "42", '"x"', "{", " ".repeat(MAX_BODY_BYTES + 1), "[".repeat(1000) + "]".repeat(1000)]) {
      const h = await harness();
      const res = await handler(post("/x", raw), h.deps);
      expect(res.status, JSON.stringify(raw.slice(0, 20))).toBe(bad);
    }
  });

  it.each(routes)("%s: a streamed body over 2 KiB without Content-Length is refused", async (_n, handler, body, bad) => {
    const h = await harness();
    const big = JSON.stringify({ ...body, pad: "x".repeat(10 * MAX_BODY_BYTES) });
    const stream = new ReadableStream({
      start(c) {
        c.enqueue(new TextEncoder().encode(big));
        c.close();
      },
    });
    const req = new Request("http://127.0.0.1:3100/x", {
      method: "POST",
      headers: { origin: "http://127.0.0.1:3100", "content-type": "application/json", "x-forwarded-for": "198.51.100.77" },
      body: stream,
      duplex: "half",
    } as RequestInit);
    expect((await handler(req, h.deps)).status).toBe(bad);
  });

  it.each(routes)("%s: unicode / emoji body is handled without 5xx", async (_n, handler, body, bad) => {
    const h = await harness();
    const res = await handler(post("/x", JSON.stringify({ ...body, checkId: "😀".repeat(40) })), h.deps);
    expect(res.status).toBe(bad);
  });

  it("content-type with charset and odd casing is accepted; text/plain and form are refused", async () => {
    const h = await harness();
    const ok = await handleCreateShare(post("/x", { checkId: CHECK }, { "content-type": "Application/JSON; charset=utf-8" }), h.deps);
    expect(ok.status).toBe(201);
    for (const ct of ["text/plain", "application/x-www-form-urlencoded", "multipart/form-data; boundary=x", "application/json-patch+json"]) {
      expect((await handleCreateShare(post("/x", { checkId: CHECK }, { "content-type": ct }), h.deps)).status, ct).toBe(400);
    }
  });
});

describe("IDN ccTLD hosts are valid public names for the checker (context for TE-checker-ui-6, deferred G-6)", () => {
  it("normalizeHost accepts example.xn--p1ai", () => {
    expect(normalizeHost("example.xn--p1ai")).toBe("example.xn--p1ai");
  });
});
