import { withCheckerUi } from "@/server/checker-ui/deps";
import { handleReportRequest } from "@/server/checker-ui/handlers";

export const dynamic = "force-dynamic";

/** POST /api/v1/report-requests -> 202 {status: "confirmation_sent"} (double opt-in; plan §4). */
export function POST(req: Request) {
  return withCheckerUi((deps) => handleReportRequest(req, deps));
}
