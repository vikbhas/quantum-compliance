/**
 * Lifecycle helpers for long-running server entry points (the tls-check consumer and the maintenance worker).
 * This is the only file besides env.ts allowed to use the Node global, and it must never
 * read configuration (SEC-scaffold-r2-1; enforced by process-grep.test.ts).
 */

/** Ctrl-C and some supervisors signal the whole process group, and npm passes the signal on too: one stop arrives several times. */
const REPEATED_SIGNAL_MS = 2_000;

/** Runs `cb` once on SIGINT or SIGTERM. For 2 s, further signals are ignored; after that, the next one ends the process at once. */
export function onShutdownSignal(cb: (signal: string) => void): void {
  let fired = false;
  const handler = (signal: string) => {
    if (fired) return;
    fired = true;
    setTimeout(() => {
      process.off("SIGINT", handler);
      process.off("SIGTERM", handler);
    }, REPEATED_SIGNAL_MS).unref();
    cb(signal);
  };
  process.on("SIGINT", handler);
  process.on("SIGTERM", handler);
}

/** Sets the exit code; the event loop drains and the program exits naturally. */
export function setExitCode(code: number): void {
  process.exitCode = code;
}

/** Working directory of the running server (apps/web for `next start`, Vitest and the workers). */
export function appDir(): string {
  return process.cwd();
}
