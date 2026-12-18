"use client";

import { useSyncExternalStore } from "react";

/**
 * Reads a capability token from the URL fragment (`#t=<43 base64url chars>`). Fragments are
 * never sent to the server or in a Referer (plan I2). Null until hydrated or when malformed.
 */
function subscribe(cb: () => void) {
  window.addEventListener("hashchange", cb);
  return () => window.removeEventListener("hashchange", cb);
}

export function useFragmentToken(): string | null {
  const hash = useSyncExternalStore(
    subscribe,
    () => window.location.hash,
    () => "",
  );
  const m = /^#t=([A-Za-z0-9_-]{43})$/.exec(hash);
  return m ? (m[1] as string) : null;
}
