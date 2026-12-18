import { parse } from "pg-connection-string";

/**
 * DATABASE_URL rule (checker-ui fix M-3; TE-checker-ui-4, SEC-checker-ui-3, DA-checker-ui-6).
 * Checked on what `pg` actually uses: pg-connection-string applies EVERY query parameter (the
 * last duplicate wins), lets `host=` override the URL host and honours `uselibpqcompat`. So:
 *  - no query parameter may appear twice;
 *  - only sslmode, sslrootcert (absolute path), application_name and connect_timeout are allowed;
 *  - if the host pg will use is not loopback: sslmode=verify-full exactly and an ssl object
 *    without rejectUnauthorized=false.
 * Runs in every NODE_ENV (env.ts, maintenance-env.ts). Returns a reason, never the URL.
 */
const ALLOWED_PARAMS = new Set(["sslmode", "sslrootcert", "application_name", "connect_timeout"]);
const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "::1"]);
/** pg-connection-string re-encodes URLs that match this, so its view could differ from ours. */
const REENCODED_BY_PG = / |%[^a-f0-9]|%[a-f0-9][^a-f0-9]/i;

function parsed(u: URL) {
  // sslrootcert is removed before parse(): it would read the file. It does not change host or ssl verification.
  const copy = new URL(u.toString());
  copy.searchParams.delete("sslrootcert");
  return parse(copy.toString());
}

export function databaseUrlProblem(url: string): string | null {
  if (REENCODED_BY_PG.test(url)) return "contains spaces or invalid percent-encoding";
  if (!URL.canParse(url)) return "is not a URL";
  const u = new URL(url);
  if (u.protocol !== "postgres:" && u.protocol !== "postgresql:") return "must be a postgres:// URL";
  const seen = new Set<string>();
  for (const [key] of u.searchParams) {
    if (seen.has(key)) return "repeats a query parameter";
    seen.add(key);
    if (!ALLOWED_PARAMS.has(key)) return "has a query parameter that is not allowed";
  }
  const rootCert = u.searchParams.get("sslrootcert");
  if (rootCert !== null && !rootCert.startsWith("/")) return "sslrootcert must be an absolute path";

  const sslmode = u.searchParams.get("sslmode");
  const hostOnly = new URL(u.toString());
  hostOnly.searchParams.delete("sslmode");
  let host: string | null | undefined;
  try {
    host = parsed(hostOnly).host;
  } catch {
    return "cannot be parsed";
  }
  if (!host || host.startsWith("/")) return "must name a TCP host";
  if (LOOPBACK_HOSTS.has(host)) return null;

  if (sslmode !== "verify-full") return "must use sslmode=verify-full for a non-loopback host";
  const ssl = parsed(u).ssl;
  if (typeof ssl !== "object" || ssl === null || (ssl as { rejectUnauthorized?: boolean }).rejectUnauthorized === false) {
    return "must verify the server certificate for a non-loopback host";
  }
  return null;
}
