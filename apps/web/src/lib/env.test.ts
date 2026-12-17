import { describe, expect, it } from "vitest";
import { loadEnv, parseEnv } from "./env";

const KEY = "k".repeat(32);
const TOKEN = "t".repeat(32);
const prod = {
  NODE_ENV: "production",
  NEXT_PUBLIC_APP_URL: "https://quantumready.example",
  REDIS_URL: "rediss://redis.internal:6380",
  TLS_WORKER_TOKEN: TOKEN,
  RATE_LIMIT_HMAC_KEY: KEY,
  TRUSTED_PROXY_HOPS: "1",
};

describe("parseEnv", () => {
  it("applies defaults outside production", () => {
    const env = parseEnv({});
    expect(env).toMatchObject({
      NODE_ENV: "development",
      NEXT_PUBLIC_APP_URL: "http://localhost:3000",
      APP_ORIGIN: "http://localhost:3000",
      REDIS_URL: "redis://127.0.0.1:6379",
      TLS_WORKER_URL: "http://127.0.0.1:8081",
      TRUSTED_PROXY_HOPS: 0,
    });
    expect(env.TLS_WORKER_TOKEN).toBeUndefined();
    // Dev/test get a random per-process HMAC key; it is never a constant in code.
    expect(env.RATE_LIMIT_HMAC_KEY).toHaveLength(64);
    expect(parseEnv({}).RATE_LIMIT_HMAC_KEY).not.toBe(env.RATE_LIMIT_HMAC_KEY);
  });

  it("rejects bad values and never echoes the value", () => {
    const secretish = "not a url sk_live_should_not_leak";
    expect(() => parseEnv({ NEXT_PUBLIC_APP_URL: secretish })).toThrowError(/NEXT_PUBLIC_APP_URL/);
    try {
      parseEnv({ NEXT_PUBLIC_APP_URL: secretish });
    } catch (e) {
      expect((e as Error).message).not.toContain(secretish);
    }
    try {
      parseEnv({ ...prod, TLS_WORKER_TOKEN: "short-secret-value" });
    } catch (e) {
      expect((e as Error).message).toContain("TLS_WORKER_TOKEN");
      expect((e as Error).message).not.toContain("short-secret-value");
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
    const rest: Record<string, string> = { ...prod };
    delete rest.NEXT_PUBLIC_APP_URL;
    expect(() => parseEnv(rest)).toThrowError(/NEXT_PUBLIC_APP_URL/);
  });

  it("accepts a complete production config", () => {
    expect(parseEnv(prod)).toMatchObject({ NODE_ENV: "production", APP_ORIGIN: "https://quantumready.example" });
  });

  it("SEC-scaffold-r2-2: production rejects http, including loopback, without the explicit test flag", () => {
    for (const url of ["http://quantumready.example", "http://localhost:3000", "http://127.0.0.1:3100"]) {
      expect(() => parseEnv({ ...prod, NEXT_PUBLIC_APP_URL: url })).toThrowError(/NEXT_PUBLIC_APP_URL/);
    }
  });

  it("SEC-scaffold-r2-2: loopback http only with QR_E2E_ALLOW_HTTP_LOOPBACK=1, never a public host", () => {
    const flag = { QR_E2E_ALLOW_HTTP_LOOPBACK: "1" };
    expect(parseEnv({ ...prod, ...flag, NEXT_PUBLIC_APP_URL: "http://127.0.0.1:3100" }).APP_ORIGIN).toBe("http://127.0.0.1:3100");
    expect(parseEnv({ ...prod, ...flag, NEXT_PUBLIC_APP_URL: "http://localhost:3100" }).APP_ORIGIN).toBe("http://localhost:3100");
    expect(() => parseEnv({ ...prod, ...flag, NEXT_PUBLIC_APP_URL: "http://quantumready.example" })).toThrowError(
      /NEXT_PUBLIC_APP_URL/,
    );
    expect(() => parseEnv({ ...prod, QR_E2E_ALLOW_HTTP_LOOPBACK: "true", NEXT_PUBLIC_APP_URL: "http://127.0.0.1:3100" })).toThrowError(
      /QR_E2E_ALLOW_HTTP_LOOPBACK/,
    );
  });

  it.each([
    "https://user:pw@quantumready.example",
    "https://user@quantumready.example",
    "https://quantumready.example/app",
    "https://quantumready.example/?x=1",
    "https://quantumready.example/#frag",
  ])("SEC-scaffold-r2-2: rejects non-origin URL %s in every environment", (url) => {
    expect(() => parseEnv({ ...prod, NEXT_PUBLIC_APP_URL: url })).toThrowError(/NEXT_PUBLIC_APP_URL/);
    expect(() => parseEnv({ NEXT_PUBLIC_APP_URL: url })).toThrowError(/NEXT_PUBLIC_APP_URL/);
  });

  it("accepts a trailing slash and normalises to the origin", () => {
    expect(parseEnv({ ...prod, NEXT_PUBLIC_APP_URL: "https://quantumready.example/" }).APP_ORIGIN).toBe(
      "https://quantumready.example",
    );
  });

  it.each(["REDIS_URL", "TLS_WORKER_TOKEN", "RATE_LIMIT_HMAC_KEY"])("production requires %s", (name) => {
    const env: Record<string, string> = { ...prod };
    delete env[name];
    expect(() => parseEnv(env)).toThrowError(new RegExp(name));
  });

  it("validates REDIS_URL, TLS_WORKER_URL, secrets and TRUSTED_PROXY_HOPS", () => {
    expect(() => parseEnv({ REDIS_URL: "http://127.0.0.1:6379" })).toThrowError(/REDIS_URL/);
    expect(() => parseEnv({ TLS_WORKER_URL: "file:///x" })).toThrowError(/TLS_WORKER_URL/);
    expect(() => parseEnv({ TLS_WORKER_TOKEN: "short" })).toThrowError(/TLS_WORKER_TOKEN/);
    expect(() => parseEnv({ RATE_LIMIT_HMAC_KEY: "short" })).toThrowError(/RATE_LIMIT_HMAC_KEY/);
    expect(() => parseEnv({ TRUSTED_PROXY_HOPS: "-1" })).toThrowError(/TRUSTED_PROXY_HOPS/);
    expect(() => parseEnv({ TRUSTED_PROXY_HOPS: "11" })).toThrowError(/TRUSTED_PROXY_HOPS/);
    expect(() => parseEnv({ TRUSTED_PROXY_HOPS: "1.5" })).toThrowError(/TRUSTED_PROXY_HOPS/);
    expect(parseEnv({ TRUSTED_PROXY_HOPS: "2" }).TRUSTED_PROXY_HOPS).toBe(2);
    expect(parseEnv({ REDIS_URL: "redis://127.0.0.1:6379/15" }).REDIS_URL).toBe("redis://127.0.0.1:6379/15");
  });

  // SEC-tls-checker-1 / RED-tls-checker-1 (RT-12): with hops=0 every visitor shares one
  // bucket, so production must state the proxy topology explicitly.
  describe("SEC-tls-checker-1: TRUSTED_PROXY_HOPS in production", () => {
    it.each([
      ["missing", undefined],
      ["empty", ""],
      ["zero", "0"],
    ])("rejects %s without the explicit opt-in", (_n, hops) => {
      const env: Record<string, string | undefined> = { ...prod, TRUSTED_PROXY_HOPS: hops };
      expect(() => parseEnv(env)).toThrowError(/TRUSTED_PROXY_HOPS/);
    });

    it("accepts 1..10", () => {
      expect(parseEnv({ ...prod, TRUSTED_PROXY_HOPS: "1" }).TRUSTED_PROXY_HOPS).toBe(1);
      expect(parseEnv({ ...prod, TRUSTED_PROXY_HOPS: "3" }).TRUSTED_PROXY_HOPS).toBe(3);
    });

    it("allows 0 or missing only with QR_ALLOW_NO_PROXY=1 (validated literal)", () => {
      const env: Record<string, string | undefined> = { ...prod, TRUSTED_PROXY_HOPS: undefined, QR_ALLOW_NO_PROXY: "1" };
      expect(parseEnv(env).TRUSTED_PROXY_HOPS).toBe(0);
      expect(parseEnv({ ...prod, TRUSTED_PROXY_HOPS: "0", QR_ALLOW_NO_PROXY: "1" }).TRUSTED_PROXY_HOPS).toBe(0);
      expect(() => parseEnv({ ...prod, TRUSTED_PROXY_HOPS: "0", QR_ALLOW_NO_PROXY: "true" })).toThrowError(/QR_ALLOW_NO_PROXY/);
    });

    it("outside production the default stays 0", () => {
      expect(parseEnv({}).TRUSTED_PROXY_HOPS).toBe(0);
    });
  });

  // SEC-tls-checker-5: no cleartext transport to a non-loopback worker or Redis in production.
  describe("SEC-tls-checker-5: TLS-only off-host transport in production", () => {
    it.each(["http://127.0.0.1:8081", "http://localhost:8081", "http://[::1]:8081", "https://worker.internal:8443"])(
      "accepts TLS_WORKER_URL %s",
      (url) => {
        expect(parseEnv({ ...prod, TLS_WORKER_URL: url }).TLS_WORKER_URL).toBe(url);
      },
    );

    it.each(["http://worker.internal:8081", "http://10.0.0.5:8081", "http://127.0.0.1.nip.io:8081"])(
      "rejects TLS_WORKER_URL %s",
      (url) => {
        expect(() => parseEnv({ ...prod, TLS_WORKER_URL: url })).toThrowError(/TLS_WORKER_URL/);
      },
    );

    it.each(["redis://127.0.0.1:6379", "redis://localhost:6379/2", "redis://[::1]:6379", "rediss://redis.internal:6380"])(
      "accepts REDIS_URL %s",
      (url) => {
        expect(parseEnv({ ...prod, REDIS_URL: url }).REDIS_URL).toBe(url);
      },
    );

    it.each(["redis://redis.internal:6379", "redis://:pw@10.0.0.7:6379"])("rejects REDIS_URL %s", (url) => {
      expect(() => parseEnv({ ...prod, REDIS_URL: url })).toThrowError(/REDIS_URL/);
    });

    it("outside production cleartext off-host is still allowed (local dev with containers)", () => {
      expect(parseEnv({ REDIS_URL: "redis://redis:6379" }).REDIS_URL).toBe("redis://redis:6379");
      expect(parseEnv({ TLS_WORKER_URL: "http://worker:8081" }).TLS_WORKER_URL).toBe("http://worker:8081");
    });
  });

  it("loadEnv validates the environment once and caches the result", () => {
    const first = loadEnv();
    expect(loadEnv()).toBe(first);
  });
});
