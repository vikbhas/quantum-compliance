export type LogFields = Record<string, string | number | boolean | undefined>;
export type Logger = (event: string, fields: LogFields) => void;

/**
 * Structured JSON log line. Callers pass only checkId, host, outcome and duration
 * (plan §6: never IPs, user agents or raw errors). Retention: 14 days at the log sink.
 */
export const jsonLog: Logger = (event, fields) => {
  console.log(JSON.stringify({ time: new Date().toISOString(), msg: event, ...fields }));
};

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
