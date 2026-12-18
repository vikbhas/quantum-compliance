import { describe, expect, it, vi } from "vitest";

const env = vi.hoisted(() => ({ PRIVACY_CONTACT_EMAIL: undefined as string | undefined }));
vi.mock("@/lib/env", () => ({ loadEnv: () => env }));

const mod = await import("./page");

/** Every string in a React element tree. */
function texts(node: unknown): string[] {
  if (typeof node === "string") return [node];
  if (Array.isArray(node)) return node.flatMap(texts);
  if (node && typeof node === "object" && "props" in node) return texts((node as { props: { children?: unknown } }).props.children);
  return [];
}

describe("F-1(b) (DA-checker-ui-r2-1): /privacy contact", () => {
  it("renders PRIVACY_CONTACT_EMAIL, never the .invalid placeholder", () => {
    env.PRIVACY_CONTACT_EMAIL = "privacy@e2e-fixture.eu";
    const all = texts(mod.default()).join("");
    expect(all).toContain("privacy@e2e-fixture.eu");
    expect(all).not.toContain(".invalid");
  });

  it("outside production without a contact it says so instead of inventing an address", () => {
    env.PRIVACY_CONTACT_EMAIL = undefined;
    const all = texts(mod.default()).join("");
    expect(all).toContain("not configured");
    expect(all).not.toMatch(/@/);
  });

  it("is rendered per request (runtime env, not the build-time env)", () => {
    expect(mod.dynamic).toBe("force-dynamic");
  });
});
