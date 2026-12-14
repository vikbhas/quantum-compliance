import { describe, expect, it } from "vitest";
import { loadEnv, parseEnv } from "./env";

describe("parseEnv", () => {
  it("applies defaults outside production", () => {
    expect(parseEnv({})).toEqual({ NODE_ENV: "development", NEXT_PUBLIC_APP_URL: "http://localhost:3000" });
  });

  it("rejects bad values and never echoes the value", () => {
    const secretish = "not a url sk_live_should_not_leak";
    expect(() => parseEnv({ NEXT_PUBLIC_APP_URL: secretish })).toThrowError(/NEXT_PUBLIC_APP_URL/);
    try {
      parseEnv({ NEXT_PUBLIC_APP_URL: secretish });
    } catch (e) {
      expect((e as Error).message).not.toContain(secretish);
    }
  });

  // SEC-scaffold-4
  it.each(["javascript:alert(1)", "file:///etc/passwd", "data:text/html,x", "ftp://example.com"])(
    "SEC-scaffold-4: rejects non-http(s) URL %s",
    (url) => {
      expect(() => parseEnv({ NEXT_PUBLIC_APP_URL: url })).toThrowError(/NEXT_PUBLIC_APP_URL/);
    },
  );

  it("SEC-scaffold-4: requires the URL in production (no silent localhost default)", () => {
    expect(() => parseEnv({ NODE_ENV: "production" })).toThrowError(/NEXT_PUBLIC_APP_URL/);
  });

  it("SEC-scaffold-4: requires https in production except for loopback", () => {
    expect(() => parseEnv({ NODE_ENV: "production", NEXT_PUBLIC_APP_URL: "http://quantumready.example" })).toThrowError(
      /NEXT_PUBLIC_APP_URL/,
    );
    expect(parseEnv({ NODE_ENV: "production", NEXT_PUBLIC_APP_URL: "https://quantumready.example" }).NEXT_PUBLIC_APP_URL).toBe(
      "https://quantumready.example",
    );
    expect(parseEnv({ NODE_ENV: "production", NEXT_PUBLIC_APP_URL: "http://127.0.0.1:3100" }).NODE_ENV).toBe("production");
  });

  it("loadEnv validates process.env once and caches the result", () => {
    const first = loadEnv();
    expect(loadEnv()).toBe(first);
  });
});
