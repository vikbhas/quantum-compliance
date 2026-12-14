import { loadEnv } from "@/lib/env";

/** Runs once when the Next.js server starts: fail fast on invalid configuration. */
export function register() {
  loadEnv();
}
