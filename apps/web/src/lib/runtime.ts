/**
 * Lifecycle helpers for long-running server entry points (the tls-check consumer).
 * This is the only file besides env.ts allowed to use the Node global, and it must never
 * read configuration (SEC-scaffold-r2-1; enforced by process-grep.test.ts).
 */

/** Runs `cb` once on SIGINT or SIGTERM. */
export function onShutdownSignal(cb: (signal: string) => void): void {
  let fired = false;
  const handler = (signal: string) => {
    if (fired) return;
    fired = true;
    cb(signal);
  };
  process.once("SIGINT", handler);
  process.once("SIGTERM", handler);
}

/** Sets the exit code; the event loop drains and the program exits naturally. */
export function setExitCode(code: number): void {
  process.exitCode = code;
}

/** Working directory of the running server (apps/web for `next start`, Vitest and the workers). */
export function appDir(): string {
  return process.cwd();
}
