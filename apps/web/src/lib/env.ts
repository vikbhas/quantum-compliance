import { z } from "zod";

/**
 * Server environment, validated once at the boundary. Add new variables here
 * (never read process.env elsewhere; ESLint and a grep test enforce this) and to .env.example.
 * Validation runs at server start via src/instrumentation.ts and at consumer start.
 */

/** 32 random bytes as hex via Web Crypto (env.ts is also bundled for the edge runtime). */
function randomHex32(): string {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]"]);

const HttpUrl = z.url({ protocol: /^https?$/ });
const Secret = z.string().min(32);

const EnvSchema = z
  .object({
    NODE_ENV: z.enum(["development", "test", "production"]).default("development"),
    NEXT_PUBLIC_APP_URL: HttpUrl.optional(),
    /** Test-only opt-in (SEC-scaffold-r2-2): allows http://loopback as the production app URL for e2e. */
    QR_E2E_ALLOW_HTTP_LOOPBACK: z.literal("1").optional(),
    REDIS_URL: z.url({ protocol: /^rediss?$/ }).optional(),
    TLS_WORKER_URL: HttpUrl.default("http://127.0.0.1:8081"),
    TLS_WORKER_TOKEN: Secret.optional(),
    RATE_LIMIT_HMAC_KEY: Secret.optional(),
    /**
     * Number of reverse proxies that APPEND to X-Forwarded-For in front of the app.
     * Required (>= 1) in production (SEC-tls-checker-1): with 0, no client IP can be derived.
     */
    TRUSTED_PROXY_HOPS: z.preprocess(
      (v) => (v === "" ? undefined : v),
      z.coerce.number().int().min(0).max(10).optional(),
    ),
    /** Explicit production opt-in for TRUSTED_PROXY_HOPS=0: every client is then unidentified. */
    QR_ALLOW_NO_PROXY: z.literal("1").optional(),
  })
  .superRefine((env, ctx) => {
    // zod 4 still runs object refinements when a field failed; never let new URL() throw here.
    if (env.NEXT_PUBLIC_APP_URL && !URL.canParse(env.NEXT_PUBLIC_APP_URL)) return;
    if (env.NEXT_PUBLIC_APP_URL) {
      const url = new URL(env.NEXT_PUBLIC_APP_URL);
      // Origin only: no userinfo, path, query or fragment (it is used for the CSRF Origin check).
      if (url.username || url.password || url.pathname !== "/" || url.search || url.hash) {
        ctx.addIssue({ code: "custom", path: ["NEXT_PUBLIC_APP_URL"], message: "must be an origin only" });
      }
    }
    if (env.NODE_ENV !== "production") return;
    for (const name of ["NEXT_PUBLIC_APP_URL", "REDIS_URL", "TLS_WORKER_TOKEN", "RATE_LIMIT_HMAC_KEY"] as const) {
      if (!env[name]) ctx.addIssue({ code: "custom", path: [name], message: "required in production" });
    }
    if ((env.TRUSTED_PROXY_HOPS ?? 0) < 1 && env.QR_ALLOW_NO_PROXY !== "1") {
      ctx.addIssue({
        code: "custom",
        path: ["TRUSTED_PROXY_HOPS"],
        message: "must be >= 1 in production (or set QR_ALLOW_NO_PROXY=1)",
      });
    }
    // SEC-tls-checker-5: cleartext http:/redis: only to a loopback host in production.
    for (const [name, secure] of [
      ["TLS_WORKER_URL", "https:"],
      ["REDIS_URL", "rediss:"],
    ] as const) {
      const value = env[name];
      if (!value || !URL.canParse(value)) continue;
      const u = new URL(value);
      if (u.protocol !== secure && !LOOPBACK_HOSTS.has(u.hostname)) {
        ctx.addIssue({ code: "custom", path: [name], message: `must use ${secure} for a non-loopback host in production` });
      }
    }
    if (!env.NEXT_PUBLIC_APP_URL) return;
    const url = new URL(env.NEXT_PUBLIC_APP_URL);
    const loopbackOptIn = env.QR_E2E_ALLOW_HTTP_LOOPBACK === "1" && LOOPBACK_HOSTS.has(url.hostname);
    if (url.protocol !== "https:" && !loopbackOptIn) {
      ctx.addIssue({ code: "custom", path: ["NEXT_PUBLIC_APP_URL"], message: "must be https in production" });
    }
  })
  .transform((env) => {
    const appUrl = env.NEXT_PUBLIC_APP_URL ?? "http://localhost:3000";
    return {
      NODE_ENV: env.NODE_ENV,
      NEXT_PUBLIC_APP_URL: appUrl,
      /** Exact origin for same-origin checks on mutating API routes. */
      APP_ORIGIN: new URL(appUrl).origin,
      REDIS_URL: env.REDIS_URL ?? "redis://127.0.0.1:6379",
      TLS_WORKER_URL: env.TLS_WORKER_URL,
      TLS_WORKER_TOKEN: env.TLS_WORKER_TOKEN,
      // Outside production a random per-process key is used, so no key ever lives in code.
      RATE_LIMIT_HMAC_KEY: env.RATE_LIMIT_HMAC_KEY ?? randomHex32(),
      TRUSTED_PROXY_HOPS: env.TRUSTED_PROXY_HOPS ?? 0,
    };
  });

export type Env = z.infer<typeof EnvSchema>;

export function parseEnv(source: Record<string, string | undefined>): Env {
  const result = EnvSchema.safeParse(source);
  if (!result.success) {
    // Report variable names only, never values (they may be secrets).
    const names = [...new Set(result.error.issues.map((i) => i.path.join(".")))].join(", ");
    throw new Error(`Invalid environment variables: ${names}`);
  }
  return result.data;
}

let cached: Env | undefined;

/** Validated process environment. Throws on first call if invalid. */
export function loadEnv(): Env {
  cached ??= parseEnv(process.env);
  return cached;
}
