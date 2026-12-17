import { NextResponse, type NextRequest } from "next/server";
import { loadEnv } from "@/lib/env";
import { buildCsp, newNonce } from "@/lib/csp";

/**
 * Per-request CSP nonce (SEC-scaffold-3). Next.js reads the nonce from the request's
 * Content-Security-Policy header and applies it to its own scripts. Pages are rendered
 * dynamically (see app/layout.tsx) so every response gets a fresh nonce.
 */
export function proxy(request: NextRequest) {
  const csp = buildCsp(newNonce(), loadEnv().NODE_ENV === "development");
  const requestHeaders = new Headers(request.headers);
  requestHeaders.set("Content-Security-Policy", csp);
  const response = NextResponse.next({ request: { headers: requestHeaders } });
  response.headers.set("Content-Security-Policy", csp);
  return response;
}

export const config = {
  matcher: [
    {
      source: "/((?!api|_next/static|_next/image|favicon.ico).*)",
      missing: [
        { type: "header", key: "next-router-prefetch" },
        { type: "header", key: "purpose", value: "prefetch" },
      ],
    },
  ],
};
