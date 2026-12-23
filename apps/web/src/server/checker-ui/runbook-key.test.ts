import { spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { recipientKey } from "./rate-limit";

/**
 * SEC-checker-ui-p7-2: the README command that computes the key of an email address from a file, run as it stands there. A file
 * that does not hold exactly one address must give an error and no key; otherwise the operator would record an erasure that deleted nothing.
 */
const webDir = path.resolve(__dirname, "../../..");
const command = /^ *(node --import tsx -e '.*' "<directory>\/request\.txt" > "<directory>\/key\.txt")$/m.exec(fs.readFileSync(path.join(webDir, "../../README.md"), "utf8"))?.[1] ?? "";
const secret = randomBytes(32).toString("hex");
let dir: string;

beforeAll(() => void (dir = fs.mkdtempSync(path.join(os.tmpdir(), "qr-key-"))));
afterAll(() => {
  vi.unstubAllEnvs();
  fs.rmSync(dir, { recursive: true });
});

function run(content: string | Buffer, hmacKey = secret, at = dir) {
  fs.writeFileSync(path.join(at, "request.txt"), content);
  vi.stubEnv("EMAIL_HMAC_KEY", hmacKey);
  const { status, stderr } = spawnSync("sh", ["-c", command.replaceAll("<directory>", at)], { cwd: webDir, encoding: "utf8" });
  return { status, stderr, key: fs.readFileSync(path.join(at, "key.txt"), "utf8") };
}

it.each(["bash", "sh"])("SEC-checker-ui-p8-2: the README command for the directory, in %s: if mktemp fails, it stops and names no directory", (shell) => {
  const create = /^ *(\S.*mktemp -d.*)$/m.exec(fs.readFileSync(path.join(webDir, "../../README.md"), "utf8"))![1]!;
  const bin = path.join(dir, "bin");
  fs.mkdirSync(bin, { recursive: true });
  fs.writeFileSync(path.join(bin, "mktemp"), "#!/bin/sh\nexit 1\n", { mode: 0o755 });
  vi.stubEnv("PATH", `${bin}:/usr/bin:/bin`);
  const failed = spawnSync(shell, ["-c", create], { cwd: dir, encoding: "utf8" });
  vi.stubEnv("PATH", "/usr/bin:/bin");
  const worked = spawnSync(shell, ["-c", create], { cwd: dir, encoding: "utf8" });
  vi.unstubAllEnvs();
  expect(failed.stdout).toBe("");
  expect(failed.status).not.toBe(0);
  const made = worked.stdout.trim();
  expect(fs.readdirSync(made)).toEqual([]);
  expect(fs.statSync(made).mode & 0o777).toBe(0o700);
  fs.rmdirSync(made);
});

it.each(["bash", "sh"])("SEC-checker-ui-p8-2: the README command that deletes the directory, in %s: only that one, also if its name has a space", (shell) => {
  const remove = /`(rm -r [^`]*<directory>[^`]*)`/.exec(fs.readFileSync(path.join(webDir, "../../README.md"), "utf8"))![1]!;
  const own = path.join(dir, "my files");
  const made = path.join(own, "tmp.x");
  fs.mkdirSync(made, { recursive: true });
  fs.mkdirSync(path.join(dir, "my"));
  fs.writeFileSync(path.join(made, "request.txt"), "x");
  expect(spawnSync(shell, ["-c", remove.replace("<directory>", made)], { cwd: dir, encoding: "utf8" })).toMatchObject({ status: 0, stderr: "" });
  expect(fs.existsSync(made)).toBe(false);
  expect(fs.existsSync(own)).toBe(true);
  expect(fs.existsSync(path.join(dir, "my"))).toBe(true);
  fs.rmdirSync(path.join(dir, "my"));
  fs.rmdirSync(own);
});

describe("SEC-checker-ui-p7-2: the README command for the key of an email address", { timeout: 30_000 }, () => {
  it.each([
    ["plain", "jane@quantumready.eu\n", "jane@quantumready.eu"],
    ["Windows line end, capitals and a tag", "Jane+news@QuantumReady.eu\r\n", "jane@quantumready.eu"],
    ["a single quote", "o'neil@quantumready.eu", "o'neil@quantumready.eu"],
  ])("%s: the key that the app stores", (_name, content, address) => {
    expect(run(content)).toEqual({ status: 0, stderr: "", key: recipientKey(address, secret) });
  });

  it.each([
    ["an empty file", ""],
    ["two addresses", "jane@quantumready.eu\nb@quantumready.eu\n"],
    ["a display name", "Jane <jane@quantumready.eu>"],
    ["invalid UTF-8", Buffer.from("jane\xff@quantumready.eu", "latin1")],
    ["control characters", "jane@quantumready.eu\x04\x03"],
    ["a command", "$(touch hit)`touch hit`'@quantumready.eu"],
  ])("%s: an error, no key, and the address is not printed", (_name, content) => {
    const r = run(content);
    expect(r).toMatchObject({ status: 1, key: "" });
    expect(r.stderr).toContain("not one valid address");
    expect(r.stderr).not.toContain("quantumready.eu");
    expect(fs.existsSync(path.join(webDir, "hit"))).toBe(false);
  });

  it("SEC-checker-ui-p9-1: a directory with a space in its name: the same key, and no other file changes", () => {
    const made = path.join(dir, "my files", "tmp.x");
    fs.mkdirSync(made, { recursive: true });
    fs.writeFileSync(path.join(dir, "my"), "own file");
    expect(run("jane@quantumready.eu", secret, made)).toEqual({ status: 0, stderr: "", key: recipientKey("jane@quantumready.eu", secret) });
    expect(fs.readFileSync(path.join(dir, "my"), "utf8")).toBe("own file");
    fs.rmSync(path.join(dir, "my"));
    fs.rmSync(path.join(dir, "my files"), { recursive: true });
  });

  it.each(["", "short"])("EMAIL_HMAC_KEY %j: an error, no key", (hmacKey) => {
    const r = run("jane@quantumready.eu", hmacKey);
    expect(r).toMatchObject({ status: 1, key: "" });
    expect(r.stderr).toContain("missing or too short");
  });
});
