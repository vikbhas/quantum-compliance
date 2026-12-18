import { ConfirmTokenSchema, ShareTokenSchema } from "@quantumready/shared";

/**
 * Absolute URLs for share links and emails (plan §2, T6). They are built ONLY from the
 * validated APP_ORIGIN, never from Host or X-Forwarded-Host, and none takes a redirect
 * parameter. Confirm tokens sit in the fragment, which browsers never send
 * to a server or in a Referer (I2).
 */

function origin(appOrigin: string): string {
  const u = new URL(appOrigin);
  if ((u.protocol !== "https:" && u.protocol !== "http:") || u.username || u.password || u.pathname !== "/" || u.search || u.hash) {
    throw new Error("urls: APP_ORIGIN must be an http(s) origin");
  }
  return u.origin;
}

export function shareUrl(appOrigin: string, token: string): string {
  return `${origin(appOrigin)}/g/${ShareTokenSchema.parse(token)}`;
}

export function confirmUrl(appOrigin: string, token: string): string {
  return `${origin(appOrigin)}/report/confirm#t=${ConfirmTokenSchema.parse(token)}`;
}
