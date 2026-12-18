import fs from "node:fs";
import path from "node:path";
import { TlsCheckResponseSchema, toSharedGrade, type SharedGrade } from "@quantumready/shared";
import { describe, expect, it, vi } from "vitest";
import type { SharedGradeLookup } from "@/server/checker-ui/handlers";

const state = vi.hoisted(() => ({ lookup: { kind: "not_found" } as SharedGradeLookup }));
vi.mock("./lookup", () => ({ lookupShare: async () => state.lookup }));
vi.mock("next/navigation", () => ({
  notFound: () => {
    throw new Error("NEXT_NOT_FOUND");
  },
}));

const { default: SharedGradePage } = await import("./page");

const FIXTURES = path.resolve(__dirname, "../../../../test-fixtures/checker-ui");
const fixture = (name: string): SharedGrade =>
  toSharedGrade(TlsCheckResponseSchema.parse(JSON.parse(fs.readFileSync(path.join(FIXTURES, name), "utf8"))))!;

/** Every string in a React element tree. */
function texts(node: unknown): string[] {
  if (typeof node === "string") return [node];
  if (Array.isArray(node)) return node.flatMap(texts);
  if (node && typeof node === "object" && "props" in node) return texts((node as { props: { children?: unknown } }).props.children);
  return [];
}

async function render(grade: SharedGrade): Promise<string> {
  state.lookup = { kind: "ok", grade, snapshotId: "s", expiresAt: new Date("2027-01-13T12:00:00Z") };
  return texts(await SharedGradePage({ params: Promise.resolve({ token: "A".repeat(22) }) })).join("\n");
}

describe("F-9 (DA-checker-ui-r2-6): certificate caveat on the /g share page fails closed", () => {
  it("positive: unknown and unobserved certificate keys show 'quantum safety not determined'", async () => {
    for (const g of [fixture("grade-a-cert-unknown.json"), { ...fixture("grade-a.json"), certKeyAlgorithm: null, certQuantumVulnerable: false }]) {
      const all = await render(g);
      expect(all).toContain("Certificate: quantum safety not determined");
      expect(all).not.toContain("not quantum-safe (");
    }
  });

  it("negative: ML-DSA shows no caveat; ECDSA shows 'not quantum-safe (ECDSA)'", async () => {
    const mldsa = await render(fixture("grade-a-cert-mldsa.json"));
    expect(mldsa).not.toMatch(/not determined|not quantum-safe/);
    const ecdsa = await render(fixture("grade-a.json"));
    expect(ecdsa).toContain("Certificate: not quantum-safe (ECDSA)");
    expect(ecdsa).not.toContain("not determined");
  });
});
