import { describe, expect, it } from "vitest";
import { API_CSP, buildCsp, newNonce } from "./csp";

function directive(csp: string, name: string) {
  return csp.split(";").map((d) => d.trim()).find((d) => d.startsWith(`${name} `)) ?? "";
}

describe("buildCsp (SEC-scaffold-3)", () => {
  it("production script-src is nonce + strict-dynamic, without unsafe-inline or unsafe-eval", () => {
    const csp = buildCsp("abc123", false);
    const script = directive(csp, "script-src");
    expect(script).toBe("script-src 'self' 'nonce-abc123' 'strict-dynamic'");
    expect(script).not.toContain("unsafe-inline");
    expect(csp).not.toContain("unsafe-eval");
    for (const d of ["default-src 'self'", "frame-ancestors 'none'", "object-src 'none'", "base-uri 'self'", "form-action 'self'", "connect-src 'self'"]) {
      expect(csp).toContain(d);
    }
  });

  it("development adds only unsafe-eval (React dev tooling)", () => {
    expect(directive(buildCsp("n", true), "script-src")).toBe("script-src 'self' 'nonce-n' 'strict-dynamic' 'unsafe-eval'");
  });

  it("rejects a nonce that could break out of the header", () => {
    expect(() => buildCsp("a'; script-src *", false)).toThrow();
    expect(() => buildCsp("", false)).toThrow();
  });

  it("newNonce is base64, >= 128 bits and unique", () => {
    const a = newNonce();
    expect(a).toMatch(/^[A-Za-z0-9+/]{22,}={0,2}$/);
    expect(newNonce()).not.toBe(a);
  });

  it("API responses get a locked-down policy", () => {
    expect(API_CSP).toBe("default-src 'none'; frame-ancestors 'none'");
  });
});
