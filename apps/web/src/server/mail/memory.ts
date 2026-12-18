import type { Mailer } from "./mailer";
import { buildEmail, type MailConfig, type MailMessage, type OutgoingEmail } from "./templates";

/** In-memory transport for unit tests: keeps the built emails. */
export class MemoryMailer implements Mailer {
  readonly transport = "memory" as const;
  readonly enabled = true;
  readonly sent: OutgoingEmail[] = [];

  constructor(private readonly cfg: MailConfig) {}

  async send(message: MailMessage): Promise<void> {
    this.sent.push(buildEmail(message, this.cfg));
  }
}
