import { describe, expect, it } from "vitest";
import { handleConfirm, handleReportRequest } from "@/server/checker-ui/handlers";
import { redactFields } from "@/server/tls-check/log";
import { harness, post, reportBody } from "./helpers";

/** Log hygiene (round-1 test-engineer review). The lead lifecycle tests were removed with M-1. */
describe("logs", () => {
  it("no log line written during the whole flow contains the address or any token", async () => {
    const h = await harness();
    await handleReportRequest(post("/x", reportBody("Secret.Person@Example.com")), h.deps);
    const token = /#t=([A-Za-z0-9_-]{43})/.exec(h.mem.sent[0]!.text)![1]!;
    await handleConfirm(post("/x", { token }), h.deps);
    const all = h.logs.join("\n").toLowerCase();
    expect(all).not.toContain("secret.person");
    expect(all).not.toContain(token.toLowerCase());
    expect(all).not.toMatch(/198\.51\./); // client IPs
  });
});

// TE-checker-ui-11 (INFO, deferred to launch gate G-4: allowlist logger before provider logging).
describe("logger denylist: keys a future caller might plausibly use (INFO)", () => {
  it.each(["ipAddress", "remoteAddr", "xForwardedFor", "recipient", "rcpt", "mail", "address", "e_mail", "confirm_link", "link"])(
    "drops %s",
    (key) => {
      expect(redactFields({ [key]: "x" })).toEqual({});
    },
  );
});
