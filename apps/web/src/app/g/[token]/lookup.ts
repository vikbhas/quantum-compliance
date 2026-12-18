import { headers } from "next/headers";
import { getCheckerUiDeps, shareLinksEnabled } from "@/server/checker-ui/deps";
import { loadSharedGrade, type SharedGradeLookup } from "@/server/checker-ui/handlers";

/**
 * Shared-grade lookup for the /g/{token} page and its OG image (rate-limited, uniform 404).
 * F-1: while SHARE_LINKS=disabled (the production default) every token is the normal 404.
 */
export async function lookupShare(token: string): Promise<SharedGradeLookup> {
  if (!shareLinksEnabled()) return { kind: "not_found" };
  const deps = await getCheckerUiDeps();
  if (!deps) return { kind: "unavailable" };
  return loadSharedGrade(token, await headers(), deps);
}
