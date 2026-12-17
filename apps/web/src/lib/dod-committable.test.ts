import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";

/**
 * RED-tls-checker-18 (+SEC-30, DA-16): scripts/dod-committable.sh must refuse a partially staged
 * tree, because `git commit` records the index while the gate copies the working tree.
 *
 * Each case runs the real script (copied byte for byte) in a throwaway git repo under the OS
 * temp dir, never in this repository. Every GIT_* variable is unset first, so a caller's
 * GIT_DIR / GIT_INDEX_FILE (e.g. inside a git hook) can never point the scratch commands at the
 * project's own index. The scratch repo has no Go module, so a run that passes the guard stops
 * at step 4; the cases assert only on what happens up to the copy (step 3).
 */
const repoRoot = path.resolve(__dirname, "../../../..");
const script = path.join(repoRoot, "scripts/dod-committable.sh");

const SETUP = String.raw`
set -eu
for v in $(env | sed -n 's/^\(GIT_[A-Za-z_]*\)=.*/\1/p'); do unset "$v"; done
git init -q .
git config user.email test@localhost
git config user.name test
git config commit.gpgsign false
mkdir -p scripts workers/tls/internal/trust
cp "$SCRIPT" scripts/dod-committable.sh
printf 'public-root-placeholder\n' > workers/tls/internal/trust/mozilla-roots.pem
if command -v sha256sum >/dev/null 2>&1; then sum="$(sha256sum workers/tls/internal/trust/mozilla-roots.pem | cut -d' ' -f1)";
else sum="$(shasum -a 256 workers/tls/internal/trust/mozilla-roots.pem | cut -d' ' -f1)"; fi
printf 'package trust\n\nconst (\n\tBundledSHA256 = "%s"\n)\n' "$sum" > workers/tls/internal/trust/trust.go
printf 'value = one\n' > config.ini
git add -A
git commit -qm base
`;

const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) fs.rmSync(d, { recursive: true, force: true });
});

function runScenario(change: string) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "qr-red18-"));
  dirs.push(dir);
  const body = `${SETUP}\n${change}\nset +e\nbash scripts/dod-committable.sh\necho "exit=$?"`;
  const r = spawnSync("bash", ["-c", `SCRIPT=${JSON.stringify(script)}\n${body}`], {
    cwd: dir,
    encoding: "utf8",
    timeout: 60_000,
  });
  const out = `${r.stdout}\n${r.stderr}`;
  const exit = Number(/exit=(\d+)\s*$/.exec(r.stdout)?.[1] ?? "-1");
  return { out, exit };
}

describe("RED-tls-checker-18: dod:committable refuses partial staging", () => {
  it("RED-tls-checker-18: staged content that differs from the working tree fails before the copy", () => {
    const { out, exit } = runScenario(
      "printf 'value = staged\\n' > config.ini\ngit add config.ini\nprintf 'value = redacted\\n' > config.ini",
    );
    expect(exit).not.toBe(0);
    expect(out).toMatch(/FAIL dod:committable: partially staged changes/);
    expect(out).not.toMatch(/ok: copied/);
  });

  it.each([
    ["clean tree", ""],
    ["unstaged changes only", "printf 'value = two\\n' > config.ini"],
    ["everything staged", "printf 'value = two\\n' > config.ini\ngit add -A"],
    ["untracked file only", "printf 'x\\n' > new.txt"],
  ])("RED-tls-checker-18: %s passes the guard and reaches the copy", (_name, change) => {
    const { out } = runScenario(change);
    expect(out).not.toMatch(/FAIL dod:committable/);
    expect(out).toMatch(/ok: index is either unchanged from HEAD or equal to the working tree/);
    expect(out).toMatch(/ok: copied \d+ files/);
  });

  it("RED-tls-checker-18: the header states the git add -A condition", () => {
    expect(fs.readFileSync(script, "utf8")).toMatch(/when committed with `git add -A`/);
  });
});
