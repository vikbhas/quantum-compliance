import { randomUUID } from "node:crypto";
import { mkdir, writeFile } from "node:fs/promises";
import path from "node:path";
import type { Mailer } from "./mailer";
import { buildEmail, type MailConfig, type MailMessage } from "./templates";

/**
 * Development/e2e transport: writes each email as a JSON file (mode 0600) into
 * MAIL_OUTBOX_DIR (mode 0700, gitignored). The files hold addresses and confirm links, so the
 * env rejects this transport in production except for the loopback e2e stack (plan I3).
 */
export class OutboxMailer implements Mailer {
  readonly transport = "outbox" as const;
  readonly enabled = true;

  constructor(
    private readonly dir: string,
    private readonly cfg: MailConfig,
  ) {}

  async send(message: MailMessage): Promise<void> {
    const email = buildEmail(message, this.cfg);
    await mkdir(this.dir, { recursive: true, mode: 0o700 });
    const file = path.join(this.dir, `${Date.now()}-${randomUUID()}.json`);
    await writeFile(file, JSON.stringify(email, null, 2), { mode: 0o600, flag: "wx" });
  }
}
