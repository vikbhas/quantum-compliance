import { createHash, randomBytes } from "node:crypto";

/**
 * Capability tokens for checker-ui (plan §5 S1/S2). Generated with the OS CSPRNG
 * (node:crypto randomBytes) and stored only as a SHA-256 digest (standard library; no
 * primitive is implemented here). The raw token exists only in the URL handed to the user.
 */

/** 128-bit share token, base64url (22 chars). */
export function newShareToken(): string {
  return randomBytes(16).toString("base64url");
}

/** 256-bit confirm token, base64url (43 chars). */
export function newConfirmToken(): string {
  return randomBytes(32).toString("base64url");
}

/** SHA-256 of the token's UTF-8 bytes: the only form that reaches the database. */
export function hashToken(token: string): Buffer {
  return createHash("sha256").update(token, "utf8").digest();
}
