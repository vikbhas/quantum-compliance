import { EmailSchema, LocaleSchema, type Locale } from "@quantumready/shared";

/**
 * Email templates (plan §3/§4, D1/T1). Every template is a constant; `{confirmUrl}` is the
 * only variable, and it must be an APP_ORIGIN confirm link with a 256-bit fragment token.
 * No host, grade, name or other user-supplied text is ever placed in an email, so the gate
 * cannot relay attacker text to a third party.
 */

export type MailTemplate = "report_confirm";

export interface MailMessage {
  to: string;
  template: MailTemplate;
  locale: Locale;
  confirmUrl: string;
}

export interface OutgoingEmail {
  from: string;
  to: string;
  subject: string;
  text: string;
  template: MailTemplate;
  locale: Locale;
}

export interface MailConfig {
  appOrigin: string;
  from: string;
}

export const REPORT_CONFIRM: Record<Locale, { subject: string; body: string }> = {
  en: {
    subject: "Your QuantumReady TLS report: please confirm your email address",
    body: [
      "Hello,",
      "",
      "someone (hopefully you) asked for a QuantumReady TLS report to be sent to this address.",
      'To download the PDF, open this link and click "Download PDF":',
      "",
      "{confirmUrl}",
      "",
      "The link is valid for 24 hours. If you did not ask for this, ignore this email.",
      "We use this address only to send this email; we do not store it. To limit how often one address can be",
      "emailed, we keep a pseudonymous code derived from it for up to 7 days.",
      "",
      "QuantumReady",
    ].join("\n"),
  },
  de: {
    subject: "Ihr QuantumReady-TLS-Bericht: Bitte bestätigen Sie Ihre E-Mail-Adresse",
    body: [
      "Guten Tag,",
      "",
      "jemand (hoffentlich Sie) hat einen QuantumReady-TLS-Bericht an diese Adresse angefordert.",
      'Um das PDF herunterzuladen, öffnen Sie diesen Link und klicken Sie auf "PDF herunterladen":',
      "",
      "{confirmUrl}",
      "",
      "Der Link ist 24 Stunden gültig. Wenn Sie dies nicht angefordert haben, ignorieren Sie diese E-Mail.",
      "Wir nutzen diese Adresse nur für den Versand dieser E-Mail; sie wird nicht gespeichert. Damit eine Adresse",
      "nicht beliebig oft angeschrieben werden kann, speichern wir bis zu 7 Tage einen daraus abgeleiteten pseudonymen Code.",
      "",
      "QuantumReady",
    ].join("\n"),
  },
};

function escapeRegExp(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\/]/g, "\\$&");
}

/** Validates every field and renders the constant template. Throws on anything unexpected. */
export function buildEmail(m: MailMessage, cfg: MailConfig): OutgoingEmail {
  if (m.template !== "report_confirm") throw new Error("mail: unknown template");
  const locale = LocaleSchema.parse(m.locale);
  const to = EmailSchema.parse(m.to);
  const origin = new URL(cfg.appOrigin).origin;
  const allowed = new RegExp(`^${escapeRegExp(origin)}/report/confirm#t=[A-Za-z0-9_-]{43}$`);
  if (!allowed.test(m.confirmUrl)) throw new Error("mail: confirmUrl must be an APP_ORIGIN confirm link");
  const t = REPORT_CONFIRM[locale];
  return {
    from: cfg.from,
    to,
    subject: t.subject,
    text: t.body.replace("{confirmUrl}", m.confirmUrl),
    template: m.template,
    locale,
  };
}
