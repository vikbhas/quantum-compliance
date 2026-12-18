import { CONSENT_TEXT_VERSION, type Locale } from "@quantumready/shared";

/**
 * Notice shown at the PDF report gate (checker-ui plan §3), version 2026-12-v3. The version is
 * stored with every report request. Any wording change needs a new version in packages/shared
 * CONSENT_TEXT_VERSION. The "8 days" is the 24 h to confirm plus 7 days after confirmation
 * (RETENTION; retention-copy.test.ts, J-3). No marketing consent is collected (plan change request 9).
 */
export interface ConsentText {
  notice: string;
  privacyLink: string;
  emailLabel: string;
  languageLabel: string;
  submit: string;
  sent: string;
}

export const CONSENT_COPY: { version: typeof CONSENT_TEXT_VERSION; text: Record<Locale, ConsentText> } = {
  version: CONSENT_TEXT_VERSION,
  text: {
    en: {
      notice:
        "We will email you a link to download this report. We use your address only to send this one email and do not store it. " +
        "To limit how often one address can be emailed, we keep a pseudonymous code derived from it for up to 8 days.",
      privacyLink: "Privacy notice",
      emailLabel: "Email address",
      languageLabel: "Report language",
      submit: "Email me the PDF report",
      sent:
        "Check your inbox: we sent you a link to download the report. It is valid for 24 hours. " +
        "If we emailed this address recently, we do not send a new email: please use the link in the earlier email.",
    },
    de: {
      notice:
        "Wir senden Ihnen einen Link zum Herunterladen dieses Berichts. Wir nutzen Ihre Adresse nur für diese eine E-Mail; sie wird nicht gespeichert. " +
        "Damit eine Adresse nicht beliebig oft angeschrieben werden kann, speichern wir bis zu 8 Tage einen daraus abgeleiteten pseudonymen Code.",
      privacyLink: "Datenschutzhinweis",
      emailLabel: "E-Mail-Adresse",
      languageLabel: "Sprache des Berichts",
      submit: "PDF-Bericht per E-Mail anfordern",
      sent:
        "Bitte prüfen Sie Ihr Postfach: Wir haben Ihnen einen Link zum Herunterladen gesendet. Er ist 24 Stunden gültig. " +
        "Wenn wir diese Adresse kürzlich angeschrieben haben, senden wir keine neue E-Mail: Bitte nutzen Sie den Link aus der früheren E-Mail.",
    },
  },
};

export function consentCopy(locale: Locale): ConsentText {
  return CONSENT_COPY.text[locale];
}
