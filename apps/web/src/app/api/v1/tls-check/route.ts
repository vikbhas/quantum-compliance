import { handleCreate } from "@/server/tls-check/handlers";
import { getTlsCheckDeps } from "@/server/tls-check/deps";

export const dynamic = "force-dynamic";

/** POST /api/v1/tls-check {host} -> 202 {checkId, status} (docs/plans/tls-checker.md §3). */
export function POST(req: Request) {
  return handleCreate(req, getTlsCheckDeps());
}
