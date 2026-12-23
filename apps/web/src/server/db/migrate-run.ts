import { spawn } from "node:child_process";
import { once } from "node:events";
import { vi } from "vitest";
import { appDir } from "@/lib/runtime";

/** Integration-test helper: runs the real `npm run db:migrate`. The caller resets the environment with vi.unstubAllEnvs(). */
export async function dbMigrate(url: string) {
  vi.stubEnv("DATABASE_URL", url);
  const started = Date.now();
  const run = spawn("npm", ["run", "--silent", "db:migrate"], { cwd: appDir(), stdio: ["ignore", "pipe", "pipe"] });
  let stdout = "";
  let stderr = "";
  run.stdout.on("data", (b: Buffer) => void (stdout += b));
  run.stderr.on("data", (b: Buffer) => void (stderr += b));
  const [status] = (await once(run, "close")) as [number | null];
  return { status, stdout, stderr, ms: Date.now() - started };
}
