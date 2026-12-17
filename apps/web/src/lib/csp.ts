/**
 * Content Security Policy (SEC-scaffold-3): per-request nonce + 'strict-dynamic' for scripts,
 * no 'unsafe-inline' scripts in production. Applied by src/proxy.ts on every page request.
 * Styles keep 'unsafe-inline' (no script execution; Tailwind/React style attributes).
 */

const NONCE_RE = /^[A-Za-z0-9+/]+={0,2}$/;

export function newNonce(): string {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return btoa(String.fromCharCode(...bytes));
}

export function buildCsp(nonce: string, isDev: boolean): string {
  if (!NONCE_RE.test(nonce)) throw new Error("csp: invalid nonce");
  return [
    "default-src 'self'",
    `script-src 'self' 'nonce-${nonce}' 'strict-dynamic'${isDev ? " 'unsafe-eval'" : ""}`,
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' data:",
    "font-src 'self'",
    "connect-src 'self'",
    "frame-ancestors 'none'",
    "base-uri 'self'",
    "form-action 'self'",
    "object-src 'none'",
  ].join("; ");
}

/** JSON API responses never render HTML. */
export const API_CSP = "default-src 'none'; frame-ancestors 'none'";
