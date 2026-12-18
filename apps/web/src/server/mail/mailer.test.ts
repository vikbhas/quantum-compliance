import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { MailDisabledError, createMailer, DisabledMailer } from "./mailer";
import { MemoryMailer } from "./memory";
import { OutboxMailer } from "./outbox";

const ORIGIN = "http://127.0.0.1:3100";
const cfg = { appOrigin: ORIGIN, from: "noreply@quantumready.example" };
const message = {
  to: "bob@e2e-fixture.eu",
  template: "report_confirm" as const,
  locale: "de" as const,
  confirmUrl: `${ORIGIN}/report/confirm#t=${"z".repeat(43)}`,
};

const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) fs.rmSync(d, { recursive: true, force: true });
});
function tmp() {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), "qr-outbox-test-"));
  dirs.push(d);
  return path.join(d, "outbox");
}

describe("Mailer transports", () => {
  it("disabled: not enabled and refuses to send", async () => {
    const m = new DisabledMailer();
    expect(m.enabled).toBe(false);
    await expect(m.send(message)).rejects.toBeInstanceOf(MailDisabledError);
  });

  it("memory: records the built email", async () => {
    const m = new MemoryMailer(cfg);
    expect(m.enabled).toBe(true);
    await m.send(message);
    expect(m.sent).toHaveLength(1);
    expect(m.sent[0]).toMatchObject({ to: message.to, from: cfg.from, locale: "de", template: "report_confirm" });
    expect(m.sent[0]?.text).toContain(message.confirmUrl);
  });

  it("memory: refuses an invalid message (nothing recorded)", async () => {
    const m = new MemoryMailer(cfg);
    await expect(m.send({ ...message, to: "x@example.com\r\nBcc: y@example.org" })).rejects.toThrow();
    expect(m.sent).toEqual([]);
  });

  it("outbox: writes one private JSON file per email into a private directory", async () => {
    const dir = tmp();
    const m = new OutboxMailer(dir, cfg);
    expect(m.enabled).toBe(true);
    await m.send(message);
    await m.send(message);
    const files = fs.readdirSync(dir);
    expect(files).toHaveLength(2);
    expect(fs.statSync(dir).mode & 0o777).toBe(0o700);
    for (const f of files) {
      expect(f).toMatch(/^\d+-[0-9a-f-]{36}\.json$/);
      expect(fs.statSync(path.join(dir, f)).mode & 0o777).toBe(0o600);
      const mail = JSON.parse(fs.readFileSync(path.join(dir, f), "utf8"));
      expect(mail).toMatchObject({ to: message.to, from: cfg.from, template: "report_confirm", locale: "de" });
      expect(mail.text).toContain(message.confirmUrl);
    }
  });

  it("outbox: an invalid message writes nothing", async () => {
    const dir = tmp();
    const m = new OutboxMailer(dir, cfg);
    await expect(m.send({ ...message, confirmUrl: "https://evil.example/report/confirm#t=" + "z".repeat(43) })).rejects.toThrow();
    expect(fs.existsSync(dir) ? fs.readdirSync(dir) : []).toEqual([]);
  });

  it("createMailer picks the transport from the env", () => {
    const base = { APP_ORIGIN: ORIGIN, MAIL_FROM: cfg.from, MAIL_OUTBOX_DIR: undefined };
    expect(createMailer({ ...base, MAIL_TRANSPORT: "disabled" })).toBeInstanceOf(DisabledMailer);
    expect(createMailer({ ...base, MAIL_TRANSPORT: "memory" })).toBeInstanceOf(MemoryMailer);
    expect(createMailer({ ...base, MAIL_TRANSPORT: "outbox", MAIL_OUTBOX_DIR: tmp() })).toBeInstanceOf(OutboxMailer);
    expect(() => createMailer({ ...base, MAIL_TRANSPORT: "outbox" })).toThrow();
  });
});
