import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";

const repoRoot = path.resolve(__dirname, "../../../..");
const read = (rel: string) => fs.readFileSync(path.join(repoRoot, rel), "utf8");

describe("L-6 (SEC-checker-ui-7): the semgrep gate scans every committable file", () => {
  const script = read("scripts/semgrep.sh");

  it("targets come from git ls-files --cached --others --exclude-standard (untracked files included)", () => {
    expect(script).toContain("git ls-files --cached --others --exclude-standard");
    expect(script).toMatch(/xargs -0 semgrep scan/);
  });

  it("keeps the CLAUDE.md rule sets and --error", () => {
    for (const flag of ["--config p/owasp-top-ten", "--config p/secrets", "--error"]) expect(script).toContain(flag);
  });
});

describe("D-1 / D-2: ADR 0003 records the round-1 decisions and the mail launch gates", () => {
  const adr = read("docs/adr/0003-checker-ui.md");

  it("D-2: a section with every launch gate G-1 to G-6 before enabling MAIL_TRANSPORT in production", () => {
    expect(adr).toContain("Preconditions for enabling MAIL_TRANSPORT in production");
    for (let g = 1; g <= 6; g++) expect(adr).toContain(`| G-${g} |`);
  });

  it("D-1: pdf-lib risk, 7-day confirmed validity, /g status, per-client UTC-day bucket, P-RCPT, plan change request 9", () => {
    for (const needle of ["Maintenance risk", "7 days", "/g/{token}` status codes", "UTC-day bucket", "P-RCPT", "plan change request 9"]) {
      expect(adr, needle).toContain(needle);
    }
    expect(read("docs/plans/checker-ui.md")).toMatch(/^9\. \*\*Marketing consent and leads removed/m);
  });
});

describe("round 3 docs and config (verdict .reviews/checker-ui/round-2/verdict.md)", () => {
  const adr = read("docs/adr/0003-checker-ui.md");
  const readme = read("README.md");

  it("F-1(c): ADR 0003 has the share-launch preconditions G-7, G-9, G-10; README and .env.example document both new variables", () => {
    expect(adr).toContain("Preconditions for `SHARE_LINKS=enabled` in production");
    for (const g of ["G-7", "G-9", "G-10"]) expect(adr).toContain(`| ${g} |`);
    const example = read(".env.example");
    for (const name of ["SHARE_LINKS", "PRIVACY_CONTACT_EMAIL"]) {
      expect(readme, name).toMatch(new RegExp(`\\|\\s*\`${name}\`\\s*\\|`));
      expect(example, name).toMatch(new RegExp(`^#?\\s*${name}=`, "m"));
    }
    // .env.example never ships a reserved placeholder for the contact as a live value.
    expect(example).not.toMatch(/^PRIVACY_CONTACT_EMAIL=.*\.invalid/m);
  });

  it("ADR 0003 §7 has G-8 and the G-1/G-3/G-4 amendments", () => {
    expect(adr).toContain("| G-8 |");
    expect(adr).toMatch(/G-1[^\n]*local part that starts with `\+`/);
    expect(adr).toMatch(/G-3[^\n]*recipient's cap state/);
    expect(adr).toMatch(/G-4[^\n]*pseudonymous recipient code/);
  });

  it("F-10 (R2-DOCS): no doc drift on the global key TTL, unsubscribe, Redis topology, env/pool comments", () => {
    expect(adr).toMatch(/\| `report:global:\{utc-day\}` \| 1 day \|/);
    expect(adr).not.toMatch(/report:global:\{utc-day\}` \| 2 days/);
    expect(readme).not.toMatch(/report:global[^\n]*2 days|global[^\n]*counter[^\n]*2 days/i);
    expect(adr).not.toMatch(/Confirm and unsubscribe/);
    expect(read("apps/web/next.config.ts")).not.toContain("/unsubscribe");
    expect(read("apps/web/src/lib/env.ts")).not.toMatch(/\bleads\b/);
    expect(read("apps/web/src/server/db/pool.ts")).not.toMatch(/verify-full\|require/);
    for (const doc of [adr, readme]) expect(doc).toContain("Redis >= 7.0, single shard (no cluster)");
  });

  it("F-6: README says migrations must run as the role that ran roles.sql", () => {
    expect(readme).toMatch(/migrations must run as the\s+role that ran `?db\/roles\.sql`?/i);
  });

  it("F-11 (SEC-checker-ui-r2-7): CI service images (redis, postgres) are pinned by digest", () => {
    const ci = read(".github/workflows/ci.yml");
    const images = [...ci.matchAll(/^\s*image:\s*((?:redis|postgres)\S*)\s*$/gm)].map((m) => m[1]!);
    expect(images.filter((i) => i.startsWith("redis")).length).toBeGreaterThanOrEqual(2);
    for (const image of images) expect(image, image).toMatch(/@sha256:[0-9a-f]{64}$/);
  });

  it("F-12 (SEC-checker-ui-r2-5): every .gitleaks.toml allowlist regex is ^<literal>$ and the literal is a shared PQ group name", async () => {
    const { PQ_KEX_GROUPS } = await import("@quantumready/shared");
    const toml = read(".gitleaks.toml");
    const lists = [...toml.matchAll(/^\s*regexes\s*=\s*\[([^\]]*)\]/gm)].map((m) => m[1]!);
    expect(lists.length).toBeGreaterThanOrEqual(1);
    const entries = lists.flatMap((l) => [...l.matchAll(/'''([^']*)'''|"((?:[^"\\]|\\.)*)"|'([^']*)'/g)].map((m) => m[1] ?? m[2] ?? m[3]!));
    expect(entries.length).toBeGreaterThanOrEqual(1);
    for (const e of entries) {
      const m = /^\^([A-Za-z0-9-]+)\$$/.exec(e);
      expect(m, `${e} must be ^<literal>$ with no regex metacharacters`).not.toBeNull();
      expect(PQ_KEX_GROUPS.has(m![1]! as never), `${m![1]} must be in PQ_KEX_GROUPS`).toBe(true);
    }
    // No path- or file-wide allowlist and no stopword shortcut.
    expect(toml).not.toMatch(/^\s*(paths|stopwords|commits)\s*=/m);
  });
});
