import { describe, expect, it } from "vitest";
import { loadEnv, parseEnv, parseMaintenanceEnv } from "./env";

const KEY = "k".repeat(32);
const TOKEN = "t".repeat(32);
const prod = {
  NODE_ENV: "production",
  NEXT_PUBLIC_APP_URL: "https://quantumready.example",
  REDIS_URL: "rediss://redis.internal:6380",
  TLS_WORKER_TOKEN: TOKEN,
  RATE_LIMIT_HMAC_KEY: KEY,
  TRUSTED_PROXY_HOPS: "1",
  DATABASE_URL: "postgres://qr_web@db.internal:5432/quantumready?sslmode=verify-full",
  PRIVACY_CONTACT_EMAIL: "privacy@e2e-fixture.eu",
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

  describe("checker-ui: database and mail", () => {
    it("defaults: mail disabled, random EMAIL_HMAC_KEY outside production, no DATABASE_URL", () => {
      const env = parseEnv({});
      expect(env.MAIL_TRANSPORT).toBe("disabled");
      expect(env.DATABASE_URL).toBeUndefined();
      expect(env.EMAIL_HMAC_KEY).toHaveLength(64);
      expect(parseEnv({}).EMAIL_HMAC_KEY).not.toBe(env.EMAIL_HMAC_KEY);
      expect(env.MAIL_FROM).toMatch(/@/);
    });

    it("production requires DATABASE_URL", () => {
      const env: Record<string, string> = { ...prod };
      delete env.DATABASE_URL;
      expect(() => parseEnv(env)).toThrowError(/DATABASE_URL/);
    });

    it.each(["mysql://db/x", "http://db/x", "not a url"])("rejects DATABASE_URL %s", (url) => {
      expect(() => parseEnv({ DATABASE_URL: url })).toThrowError(/DATABASE_URL/);
    });

    it.each([
      "postgres://qr@127.0.0.1:5432/qr",
      "postgresql://qr@localhost/qr",
      "postgres://qr@[::1]/qr",
      "postgres://qr@db.internal/qr?sslmode=verify-full",
    ])("production accepts DATABASE_URL %s", (url) => {
      expect(parseEnv({ ...prod, DATABASE_URL: url }).DATABASE_URL).toBe(url);
    });

    it.each([
      "postgres://qr@db.internal/qr",
      "postgres://qr@db.internal/qr?sslmode=disable",
      "postgres://qr@db.internal/qr?sslmode=prefer",
      "postgres://qr@db.internal/qr?sslmode=allow",
      "postgres://qr@10.0.0.9/qr?sslmode=no-verify",
      "postgres://qr@db.internal/qr?sslmode=require",
    ])("production: DATABASE_URL TLS required off-loopback, rejects %s", (url) => {
      expect(() => parseEnv({ ...prod, DATABASE_URL: url })).toThrowError(/DATABASE_URL/);
    });

    it("never echoes the DATABASE_URL (it may hold a password)", () => {
      const url = "postgres://u:hunter2-not-a-secret@db.internal/qr";
      try {
        parseEnv({ ...prod, DATABASE_URL: url });
        expect.unreachable();
      } catch (e) {
        expect((e as Error).message).not.toContain("hunter2");
      }
    });

    it("rejects an unknown MAIL_TRANSPORT", () => {
      expect(() => parseEnv({ MAIL_TRANSPORT: "smtp" })).toThrowError(/MAIL_TRANSPORT/);
    });

    it("I3: outbox is rejected in production", () => {
      expect(() => parseEnv({ ...prod, MAIL_TRANSPORT: "outbox", MAIL_OUTBOX_DIR: "/tmp/outbox" })).toThrowError(/MAIL_TRANSPORT/);
    });

    it("I3: memory is rejected in production", () => {
      expect(() => parseEnv({ ...prod, MAIL_TRANSPORT: "memory" })).toThrowError(/MAIL_TRANSPORT/);
    });

    it("I3: outbox in a production build only for the loopback e2e stack (same opt-in as SEC-scaffold-r2-2)", () => {
      const e2e = {
        ...prod,
        NEXT_PUBLIC_APP_URL: "http://127.0.0.1:3100",
        QR_E2E_ALLOW_HTTP_LOOPBACK: "1",
        MAIL_TRANSPORT: "outbox",
        MAIL_OUTBOX_DIR: "/tmp/qr-outbox",
        EMAIL_HMAC_KEY: "e".repeat(32),
      };
      expect(parseEnv(e2e).MAIL_TRANSPORT).toBe("outbox");
      // The flag alone (with a public https origin) does not enable it.
      expect(() =>
        parseEnv({ ...e2e, NEXT_PUBLIC_APP_URL: "https://quantumready.example" }),
      ).toThrowError(/MAIL_TRANSPORT/);
    });

    it("outbox requires an absolute MAIL_OUTBOX_DIR", () => {
      expect(() => parseEnv({ MAIL_TRANSPORT: "outbox" })).toThrowError(/MAIL_OUTBOX_DIR/);
      expect(() => parseEnv({ MAIL_TRANSPORT: "outbox", MAIL_OUTBOX_DIR: "relative/dir" })).toThrowError(/MAIL_OUTBOX_DIR/);
      expect(parseEnv({ MAIL_TRANSPORT: "outbox", MAIL_OUTBOX_DIR: "/tmp/x" }).MAIL_OUTBOX_DIR).toBe("/tmp/x");
    });

    it("EMAIL_HMAC_KEY: >= 32 chars; required in production when mail is enabled", () => {
      expect(() => parseEnv({ EMAIL_HMAC_KEY: "short" })).toThrowError(/EMAIL_HMAC_KEY/);
      expect(parseEnv(prod).MAIL_TRANSPORT).toBe("disabled");
      const e2e = { ...prod, NEXT_PUBLIC_APP_URL: "http://127.0.0.1:3100", QR_E2E_ALLOW_HTTP_LOOPBACK: "1" };
      expect(() => parseEnv({ ...e2e, MAIL_TRANSPORT: "outbox", MAIL_OUTBOX_DIR: "/tmp/x" })).toThrowError(/EMAIL_HMAC_KEY/);
    });

    it("MAIL_FROM must be a plain address", () => {
      expect(parseEnv({ MAIL_FROM: "reports@quantumready.example" }).MAIL_FROM).toBe("reports@quantumready.example");
      expect(() => parseEnv({ MAIL_FROM: "x@y.example\r\nBcc: z@w.example" })).toThrowError(/MAIL_FROM/);
    });
  });

  describe("F-1 (DA-checker-ui-r2-1): share-link launch gate and privacy contact", () => {
    it("F-1(a): SHARE_LINKS defaults to disabled in production and enabled outside it", () => {
      expect(parseEnv(prod).SHARE_LINKS).toBe("disabled");
      expect(parseEnv({}).SHARE_LINKS).toBe("enabled");
      expect(parseEnv({ NODE_ENV: "test" }).SHARE_LINKS).toBe("enabled");
    });

    it("F-1(a): SHARE_LINKS accepts only enabled|disabled, explicitly, in every NODE_ENV", () => {
      expect(parseEnv({ ...prod, SHARE_LINKS: "enabled" }).SHARE_LINKS).toBe("enabled");
      expect(parseEnv({ ...prod, SHARE_LINKS: "disabled" }).SHARE_LINKS).toBe("disabled");
      expect(parseEnv({ SHARE_LINKS: "disabled" }).SHARE_LINKS).toBe("disabled");
      for (const bad of ["true", "1", "on", "Enabled", "yes"]) {
        expect(() => parseEnv({ ...prod, SHARE_LINKS: bad })).toThrowError(/SHARE_LINKS/);
      }
    });

    it("F-1(b): PRIVACY_CONTACT_EMAIL is required in production and optional outside it", () => {
      const env: Record<string, string> = { ...prod };
      delete env.PRIVACY_CONTACT_EMAIL;
      expect(() => parseEnv(env)).toThrowError(/PRIVACY_CONTACT_EMAIL/);
      expect(parseEnv(prod).PRIVACY_CONTACT_EMAIL).toBe("privacy@e2e-fixture.eu");
      expect(parseEnv({}).PRIVACY_CONTACT_EMAIL).toBeUndefined();
    });

    it("F-1(b): PRIVACY_CONTACT_EMAIL is validated with EmailSchema (lower-cased; header injection refused)", () => {
      expect(parseEnv({ ...prod, PRIVACY_CONTACT_EMAIL: "Privacy@E2E-Fixture.EU" }).PRIVACY_CONTACT_EMAIL).toBe("privacy@e2e-fixture.eu");
      for (const bad of ["not-an-address", "a@b.eu\r\nBcc: c@d.eu", "Privacy <privacy@e2e-fixture.eu>", "privacy@127.0.0.1"]) {
        expect(() => parseEnv({ ...prod, PRIVACY_CONTACT_EMAIL: bad })).toThrowError(/PRIVACY_CONTACT_EMAIL/);
      }
    });

    it.each([
      "privacy@quantumready.invalid",
      "privacy@x.invalid",
      "privacy@quantumready.example",
      "privacy@a.b.example",
      "privacy@quantumready.test",
      "privacy@app.localhost",
      "privacy@example.com",
      "privacy@example.net",
      "privacy@example.org",
      // J-6 (TE-checker-ui-r3-3, SEC-checker-ui-r3-5, RED-checker-ui-r3-3): subdomains and .alt (RFC 9476).
      "p@mail.example.com",
      "p@quantumready.example.org",
      "privacy@mail.example.com",
      "privacy@www.example.org",
      "privacy@a.b.example.net",
      "privacy@x.alt",
    ])("F-1(b): refuses the placeholder/reserved contact %s (every NODE_ENV)", (addr) => {
      expect(() => parseEnv({ ...prod, PRIVACY_CONTACT_EMAIL: addr })).toThrowError(/PRIVACY_CONTACT_EMAIL/);
      expect(() => parseEnv({ PRIVACY_CONTACT_EMAIL: addr })).toThrowError(/PRIVACY_CONTACT_EMAIL/);
    });

    it("F-1(b): a domain that only contains a reserved label is accepted", () => {
      for (const ok of ["privacy@example.com.eu", "privacy@myexample.com", "privacy@testing.eu", "privacy@invalid-domain.eu", "privacy@mail.myexample.com", "privacy@alt.eu", "privacy@basalt.eu"]) {
        expect(parseEnv({ ...prod, PRIVACY_CONTACT_EMAIL: ok }).PRIVACY_CONTACT_EMAIL).toBe(ok);
      }
    });
  });

  it("loadEnv validates the environment once and caches the result", () => {
    const first = loadEnv();
    expect(loadEnv()).toBe(first);
  });
});

describe("L-7 (DA-checker-ui-7): maintenance env for db:migrate and worker:maintenance", () => {
  it("starts with only DATABASE_URL: no TLS_WORKER_TOKEN, RATE_LIMIT_HMAC_KEY or NODE_ENV needed", () => {
    const env = parseMaintenanceEnv({ DATABASE_URL: "postgres://qr_maintenance@db.internal/qr?sslmode=verify-full" });
    expect(env).toEqual({ DATABASE_URL: "postgres://qr_maintenance@db.internal/qr?sslmode=verify-full", REDIS_URL: "redis://127.0.0.1:6379" });
    expect(Object.keys(env)).not.toContain("TLS_WORKER_TOKEN");
    expect(Object.keys(env)).not.toContain("RATE_LIMIT_HMAC_KEY");
  });

  it("requires DATABASE_URL and applies the M-3 rule in every NODE_ENV", () => {
    expect(() => parseMaintenanceEnv({})).toThrowError(/DATABASE_URL/);
    for (const NODE_ENV of [undefined, "development", "production"]) {
      expect(() => parseMaintenanceEnv({ NODE_ENV, DATABASE_URL: "postgres://postgres@db.internal/qr" })).toThrowError(/DATABASE_URL/);
      expect(() =>
        parseMaintenanceEnv({ NODE_ENV, DATABASE_URL: "postgres://postgres@db.internal/qr?sslmode=require&uselibpqcompat=true" }),
      ).toThrowError(/DATABASE_URL/);
    }
  });

  it("REDIS_URL: rediss: for a non-loopback host, redis: on loopback; an empty value means the default", () => {
    const db = "postgres://q@127.0.0.1/qr";
    expect(() => parseMaintenanceEnv({ DATABASE_URL: db, REDIS_URL: "redis://redis.internal:6379" })).toThrowError(/REDIS_URL/);
    expect(parseMaintenanceEnv({ DATABASE_URL: db, REDIS_URL: "rediss://redis.internal:6380" }).REDIS_URL).toBe("rediss://redis.internal:6380");
    expect(parseMaintenanceEnv({ DATABASE_URL: db, REDIS_URL: "redis://127.0.0.1:6379/2" }).REDIS_URL).toBe("redis://127.0.0.1:6379/2");
    expect(parseMaintenanceEnv({ DATABASE_URL: db, REDIS_URL: "" }).REDIS_URL).toBe("redis://127.0.0.1:6379");
    expect(() => parseMaintenanceEnv({ DATABASE_URL: db, REDIS_URL: "http://x" })).toThrowError(/REDIS_URL/);
  });

  it("never echoes the URL", () => {
    try {
      parseMaintenanceEnv({ DATABASE_URL: "postgres://u:hunter2-not-a-secret@db.internal/qr" });
      expect.unreachable();
    } catch (e) {
      expect((e as Error).message).not.toContain("hunter2");
    }
  });
});
