import { shareLinksEnabled, withCheckerUi } from "@/server/checker-ui/deps";
import { handleCreateShare, shareDisabledResponse } from "@/server/checker-ui/handlers";

export const dynamic = "force-dynamic";

/**
 * POST /api/v1/shares {checkId} -> 201 {shareUrl, expiresAt} (docs/plans/checker-ui.md §4).
 * F-1: 503 share_disabled while SHARE_LINKS=disabled (the production default), before any wiring.
 */
export function POST(req: Request) {
  if (!shareLinksEnabled()) return shareDisabledResponse();
  return withCheckerUi((deps) => handleCreateShare(req, deps));
}
