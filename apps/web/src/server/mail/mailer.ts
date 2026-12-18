import type { Env } from "@/lib/env";
import { MemoryMailer } from "./memory";
import { OutboxMailer } from "./outbox";
import type { MailMessage } from "./templates";

/**
 * The only way the app sends email (ADR 0003). A real provider (SPF/DKIM/DMARC, bounces,
 * EU DPA) is the follow-up `email-provider` feature; until then production runs `disabled`,
 * which hides the report gate and makes the API answer 503 `email_disabled`.
 */
export interface Mailer {
  readonly transport: "disabled" | "outbox" | "memory";
  /** False only for `disabled`. */
  readonly enabled: boolean;
  send(message: MailMessage): Promise<void>;
}

export class MailDisabledError extends Error {
  constructor() {
    super("mail: transport disabled");
  }
}

export class DisabledMailer implements Mailer {
  readonly transport = "disabled" as const;
  readonly enabled = false;
  async send(message: MailMessage): Promise<void> {
    void message;
    throw new MailDisabledError();
  }
}

export function createMailer(env: Pick<Env, "MAIL_TRANSPORT" | "MAIL_OUTBOX_DIR" | "MAIL_FROM" | "APP_ORIGIN">): Mailer {
  const cfg = { appOrigin: env.APP_ORIGIN, from: env.MAIL_FROM };
  switch (env.MAIL_TRANSPORT) {
    case "memory":
      return new MemoryMailer(cfg);
    case "outbox":
      if (!env.MAIL_OUTBOX_DIR) throw new Error("mail: MAIL_OUTBOX_DIR is required for outbox");
      return new OutboxMailer(env.MAIL_OUTBOX_DIR, cfg);
    default:
      return new DisabledMailer();
  }
}
