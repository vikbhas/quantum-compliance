import { handleGet } from "@/server/tls-check/handlers";
import { getTlsCheckDeps } from "@/server/tls-check/deps";

export const dynamic = "force-dynamic";

/** GET /api/v1/tls-check/{checkId} -> 200 TlsCheckResponse | 404. */
export async function GET(_req: Request, ctx: { params: Promise<{ checkId: string }> }) {
  const { checkId } = await ctx.params;
  return handleGet(checkId, getTlsCheckDeps());
}
