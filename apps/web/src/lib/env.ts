import { EmailSchema } from "@quantumready/shared";
import { z } from "zod";
import { databaseUrlProblem } from "./database-url";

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

/**
 * F-1(b): reserved/placeholder mail domains that can never receive a privacy or takedown request
 * (RFC 2606 / RFC 6761 names). A domain is refused if it IS or ENDS IN one of the TLD labels, or
 * is exactly one of the example second-level domains.
 */
const UNDELIVERABLE_TLDS = ["invalid", "example", "test", "localhost"];
const UNDELIVERABLE_DOMAINS = new Set(["example.com", "example.net", "example.org"]);

export function isPlaceholderMailDomain(address: string): boolean {
  const domain = address.slice(address.lastIndexOf("@") + 1).toLowerCase();
  if (UNDELIVERABLE_DOMAINS.has(domain)) return true;
  return UNDELIVERABLE_TLDS.some((tld) => domain === tld || domain.endsWith(`.${tld}`));
}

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
    /** checker-ui: Postgres (share links, report requests). Required in production. */
    DATABASE_URL: z.url({ protocol: /^postgres(ql)?$/ }).optional(),
    /** HMAC key for the 7-day per-recipient email cap key (ADR 0003). */
    EMAIL_HMAC_KEY: Secret.optional(),
    /** disabled (production default until the email-provider feature) | outbox (dev/e2e files) | memory (tests). */
    MAIL_TRANSPORT: z.enum(["disabled", "outbox", "memory"]).default("disabled"),
    MAIL_OUTBOX_DIR: z
      .string()
      .refine((p) => p.startsWith("/"), "must be an absolute path")
      .optional(),
    MAIL_FROM: z.email().max(254).default("noreply@quantumready.invalid"),
    /**
     * F-1(a): share links and their /g pages and OG images. Default `disabled` in production until
     * the share-launch preconditions (ADR 0003 G-7, G-9, G-10) are met; `enabled` outside production.
     */
    SHARE_LINKS: z.enum(["enabled", "disabled"]).optional(),
    /** F-1(b): privacy / Art. 17 / takedown contact shown on /privacy. Required in production. */
    PRIVACY_CONTACT_EMAIL: EmailSchema.optional(),
  })
  .superRefine((env, ctx) => {
    if (env.MAIL_TRANSPORT === "outbox" && !env.MAIL_OUTBOX_DIR) {
      ctx.addIssue({ code: "custom", path: ["MAIL_OUTBOX_DIR"], message: "required for MAIL_TRANSPORT=outbox" });
    }
    // M-3 / DA-checker-ui-6: the DATABASE_URL TLS rule applies in every NODE_ENV, on pg's own parse.
    if (typeof env.DATABASE_URL === "string") {
      const problem = databaseUrlProblem(env.DATABASE_URL);
      if (problem) ctx.addIssue({ code: "custom", path: ["DATABASE_URL"], message: problem });
    }
    if (typeof env.PRIVACY_CONTACT_EMAIL === "string" && isPlaceholderMailDomain(env.PRIVACY_CONTACT_EMAIL)) {
      ctx.addIssue({ code: "custom", path: ["PRIVACY_CONTACT_EMAIL"], message: "must be a deliverable address, not a reserved domain" });
    }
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
    for (const name of [
      "NEXT_PUBLIC_APP_URL",
      "REDIS_URL",
      "TLS_WORKER_TOKEN",
      "RATE_LIMIT_HMAC_KEY",
      "DATABASE_URL",
      "PRIVACY_CONTACT_EMAIL",
    ] as const) {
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
    if (env.MAIL_TRANSPORT !== "disabled" && !env.EMAIL_HMAC_KEY) {
      ctx.addIssue({ code: "custom", path: ["EMAIL_HMAC_KEY"], message: "required in production when mail is enabled" });
    }
    const appUrl = env.NEXT_PUBLIC_APP_URL ? new URL(env.NEXT_PUBLIC_APP_URL) : null;
    const loopbackOptIn = env.QR_E2E_ALLOW_HTTP_LOOPBACK === "1" && appUrl !== null && LOOPBACK_HOSTS.has(appUrl.hostname);
    // I3: no real provider exists yet. `memory` never runs in production; `outbox` (files with
    // addresses) only in the loopback e2e stack, behind the same explicit opt-in as http loopback.
    if (env.MAIL_TRANSPORT === "memory" || (env.MAIL_TRANSPORT === "outbox" && !loopbackOptIn)) {
      ctx.addIssue({ code: "custom", path: ["MAIL_TRANSPORT"], message: "only 'disabled' is allowed in production" });
    }
    if (appUrl && appUrl.protocol !== "https:" && !loopbackOptIn) {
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
      DATABASE_URL: env.DATABASE_URL,
      EMAIL_HMAC_KEY: env.EMAIL_HMAC_KEY ?? randomHex32(),
      MAIL_TRANSPORT: env.MAIL_TRANSPORT,
      MAIL_OUTBOX_DIR: env.MAIL_OUTBOX_DIR,
      MAIL_FROM: env.MAIL_FROM,
      SHARE_LINKS: env.SHARE_LINKS ?? (env.NODE_ENV === "production" ? "disabled" : "enabled"),
      PRIVACY_CONTACT_EMAIL: env.PRIVACY_CONTACT_EMAIL,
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

/**
 * Narrow environment for `npm run db:migrate` and `npm run worker:maintenance` (fix L-7,
 * DA-checker-ui-7): only DATABASE_URL (required, M-3 rule) and REDIS_URL (rediss: for a
 * non-loopback host, in every NODE_ENV). No TLS_WORKER_TOKEN, RATE_LIMIT_HMAC_KEY or other
 * web-app secret is required or read, so the maintenance role needs none of them.
 */
const MaintenanceEnvSchema = z
  .object({
    DATABASE_URL: z.string().min(1),
    REDIS_URL: z.url({ protocol: /^rediss?$/ }).default("redis://127.0.0.1:6379"),
  })
  .superRefine((env, ctx) => {
    const problem = databaseUrlProblem(env.DATABASE_URL);
    if (problem) ctx.addIssue({ code: "custom", path: ["DATABASE_URL"], message: problem });
    if (URL.canParse(env.REDIS_URL)) {
      const u = new URL(env.REDIS_URL);
      if (u.protocol !== "rediss:" && !LOOPBACK_HOSTS.has(u.hostname)) {
        ctx.addIssue({ code: "custom", path: ["REDIS_URL"], message: "must use rediss: for a non-loopback host" });
      }
    }
  });

export type MaintenanceEnv = z.infer<typeof MaintenanceEnvSchema>;

export function parseMaintenanceEnv(source: Record<string, string | undefined>): MaintenanceEnv {
  const result = MaintenanceEnvSchema.safeParse({ DATABASE_URL: source.DATABASE_URL, REDIS_URL: source.REDIS_URL || undefined });
  if (!result.success) {
    const names = [...new Set(result.error.issues.map((i) => i.path.join(".")))].join(", ");
    throw new Error(`Invalid environment variables: ${names}`);
  }
  return result.data;
}

/** Validated maintenance environment (db:migrate, worker:maintenance). */
export function loadMaintenanceEnv(): MaintenanceEnv {
  return parseMaintenanceEnv(process.env);
}
