export type LogFields = Record<string, string | number | boolean | undefined>;
export type Logger = (event: string, fields: LogFields) => void;

/**
 * Structured JSON log line. Callers pass only checkId, host, outcome and duration
 * (plan §6: never IPs, user agents or raw errors). Retention: 14 days at the log sink.
 */
export const jsonLog: Logger = (event, fields) => {
  console.log(JSON.stringify({ time: new Date().toISOString(), msg: event, ...redactFields(fields) }));
};

/** Exact keys that are never logged (checker-ui I3), compared case-insensitively. */
const DENY_KEYS = new Set(["email", "to", "from", "token", "ip", "url"]);
/** Key fragments that are never logged: any *token*, *email*, *ip (clientIp), *url (confirmUrl). */
const DENY_PATTERN = /token|email|ip$|url$|password|secret/i;

/**
 * Drops personal data and capabilities from log fields (checker-ui plan §5 I2/I3): email
 * addresses, confirm/share tokens, URLs that carry them and IP addresses. Callers
 * log a truncated HMAC (`rcptRef`, `client`) instead.
 */
export function redactFields(fields: LogFields): LogFields {
  const out: LogFields = {};
  for (const [key, value] of Object.entries(fields)) {
    if (DENY_KEYS.has(key.toLowerCase()) || DENY_PATTERN.test(key)) continue;
    out[key] = value;
  }
  return out;
}

/**
 * Wraps a logger so it emits at most one event per `intervalMs` (for warnings that could
 * otherwise be triggered on every request).
 */
export function throttled(log: Logger, intervalMs: number, nowMs: () => number = () => Date.now()): Logger {
  let last = -Infinity;
  return (event, fields) => {
    const t = nowMs();
    if (t - last < intervalMs) return;
    last = t;
    log(event, fields);
  };
}
