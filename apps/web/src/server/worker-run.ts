import { execFileSync, spawn } from "node:child_process";
import { once } from "node:events";
import { setTimeout as sleep } from "node:timers/promises";
import { appDir } from "@/lib/runtime";

type StopSignal = "TERM" | "INT";
/** Through the shell's own `kill`, in the form that POSIX defines for a process group (negative target). */
const send = (signal: string, target: number) => void execFileSync("sh", ["-c", 'kill -s "$0" -- "$1"', signal, String(target)], { stdio: "ignore" });

/**
 * Integration-test helper: runs the real `npm run <script>` of a worker in its own group, so that a signal can reach npm and the worker
 * together, as with Ctrl-C. The caller sets the environment with vi.stubEnv().
 */
export function npmWorker(script: "worker:maintenance" | "worker:tls", file: string) {
  const child = spawn("npm", ["run", "--silent", script], { cwd: appDir(), detached: true, stdio: ["ignore", "pipe", "pipe"] });
  let output = "";
  for (const stream of [child.stdout, child.stderr]) stream.on("data", (b: Buffer) => void (output += b));
  let closed = false;
  const exited = once(child, "close") as Promise<[number | null, string | null]>;
  void exited.then(() => (closed = true)); // every program of the group has ended; its number may belong to somebody else now
  const group = child.pid!;
  /** The process ids of the worker itself, without npm and its shell. */
  const own = () => {
    const rows = execFileSync("ps", ["-axo", "pid=,pgid=,command="], { encoding: "utf8" }).split("\n").map((l) => l.trim().split(/\s+/));
    return rows.filter((r) => Number(r[1]) === group && r.includes(file) && !/(^|\/)(npm|sh|bash|dash)$/.test(r[2]!)).map((r) => Number(r[0]));
  };
  return {
    output: () => output,
    /** The worker's own process exists. Right after that it is still loading. */
    hasStarted: () => own().length > 0,
    signalGroup: (signal: StopSignal) => send(signal, -group),
    signalNpm: (signal: StopSignal) => send(signal, group),
    /** Pauses the worker itself, as on a busy machine: it handles a signal only after that. */
    pause(ms = 200) {
      const pid = Math.max(...own());
      send("STOP", pid);
      setTimeout(() => {
        try {
          send("CONT", pid);
        } catch {
          // it was killed while it was paused
        }
      }, ms);
    },
    /** How it ended, or "still running". A signal and the exit code 128 + n count as the same. */
    async ended(limitMs: number) {
      const how = await Promise.race([exited, sleep(limitMs, "still running" as const)]);
      if (typeof how === "string") return how;
      const [code, by] = how;
      return code === 143 || by === "SIGTERM" ? "SIGTERM" : code === 130 || by === "SIGINT" ? "SIGINT" : code;
    },
    async kill() {
      if (!closed) {
        try {
          send("KILL", -group);
        } catch {
          // already gone
        }
      }
      await exited;
    },
  };
}
