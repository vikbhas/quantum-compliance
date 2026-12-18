import { ConfirmTokenSchema, ShareTokenSchema } from "@quantumready/shared";
import { describe, expect, it } from "vitest";
import { hashToken, newConfirmToken, newShareToken } from "./tokens";

describe("tokens (S1/S2)", () => {
  it("share tokens: 128-bit, base64url, unique", () => {
    const seen = new Set<string>();
    for (let i = 0; i < 200; i++) {
      const t = newShareToken();
      expect(ShareTokenSchema.safeParse(t).success).toBe(true);
      expect(Buffer.from(t, "base64url")).toHaveLength(16);
      seen.add(t);
    }
    expect(seen.size).toBe(200);
  });

  it("confirm tokens: 256-bit, base64url, unique", () => {
    const a = newConfirmToken();
    expect(ConfirmTokenSchema.safeParse(a).success).toBe(true);
    expect(Buffer.from(a, "base64url")).toHaveLength(32);
    expect(newConfirmToken()).not.toBe(a);
  });

  it("hashToken is SHA-256 (32 bytes), deterministic, and never equals the token", () => {
    const t = newShareToken();
    const h = hashToken(t);
    expect(h).toBeInstanceOf(Buffer);
    expect(h).toHaveLength(32);
    expect(hashToken(t).equals(h)).toBe(true);
    expect(hashToken(newShareToken()).equals(h)).toBe(false);
    expect(h.toString("base64url")).not.toBe(t);
    // Known answer: SHA-256("abc").
    expect(hashToken("abc").toString("hex")).toBe("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  });
});
