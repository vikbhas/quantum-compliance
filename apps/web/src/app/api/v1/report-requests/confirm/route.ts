import { withCheckerUi } from "@/server/checker-ui/deps";
import { handleConfirm } from "@/server/checker-ui/handlers";

export const dynamic = "force-dynamic";

/** POST /api/v1/report-requests/confirm {token} -> 200 application/pdf | 404 (plan §4). */
export function POST(req: Request) {
  return withCheckerUi((deps) => handleConfirm(req, deps));
}
