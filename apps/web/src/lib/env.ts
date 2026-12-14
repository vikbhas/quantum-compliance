import { z } from "zod";

/**
 * Server environment, validated once at the boundary. Add new variables here
 * (never read process.env elsewhere; ESLint enforces this) and to .env.example.
 * Validation runs at server start via src/instrumentation.ts.
 */

const LOCAL_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]"]);

const HttpUrl = z.url({ protocol: /^https?$/ });

const EnvSchema = z
  .object({
    NODE_ENV: z.enum(["development", "test", "production"]).default("development"),
    NEXT_PUBLIC_APP_URL: HttpUrl.optional(),
  })
  .superRefine((env, ctx) => {
    if (env.NODE_ENV !== "production") return;
    if (!env.NEXT_PUBLIC_APP_URL) {
      ctx.addIssue({ code: "custom", path: ["NEXT_PUBLIC_APP_URL"], message: "required in production" });
      return;
    }
    const url = new URL(env.NEXT_PUBLIC_APP_URL);
    // Plain http is only allowed for local production builds (e.g. e2e tests).
    if (url.protocol !== "https:" && !LOCAL_HOSTS.has(url.hostname)) {
      ctx.addIssue({ code: "custom", path: ["NEXT_PUBLIC_APP_URL"], message: "must be https in production" });
    }
  })
  .transform((env) => ({
    NODE_ENV: env.NODE_ENV,
    NEXT_PUBLIC_APP_URL: env.NEXT_PUBLIC_APP_URL ?? "http://localhost:3000",
  }));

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
