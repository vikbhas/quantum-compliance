import { GradeReasonSchema, TlsErrorCodeSchema, type TlsObservation } from "@quantumready/shared";
import { describe, expect, it } from "vitest";
import { COMPAT_HINT, ERRORS, GRADE_LABEL, NO_GRADE, REASONS, compatHintFor, pqStatusText, scopeNote, scopeNoteFor } from "./check-copy";

const tls = (kexGroup: TlsObservation["kexGroup"], kexGroupId = 0) => ({ kexGroup, kexGroupId });

describe("result page copy (round 2, fix 4)", () => {
  it("DA-tls-checker-7: SecP384r1MLKEM1024 shows post-quantum yes", () => {
    expect(pqStatusText(tls("SecP384r1MLKEM1024", 4589))).toBe("Post-quantum key exchange: yes (SecP384r1MLKEM1024)");
  });

  it.each([
    ["X25519MLKEM768", "yes"],
    ["SecP256r1MLKEM768", "yes"],
    ["MLKEM1024", "yes"],
    ["X25519", "no"],
    ["P-256", "no"],
  ] as const)("pqStatusText %s -> %s", (g, yn) => {
    expect(pqStatusText(tls(g))).toBe(`Post-quantum key exchange: ${yn} (${g})`);
  });

  it("names RSA key transport and unknown groups without guessing", () => {
    expect(pqStatusText(tls("none"))).toBe("Post-quantum key exchange: no (RSA key transport)");
    expect(pqStatusText(tls("unknown", 65000))).toBe("Post-quantum key exchange: unknown (group 65000)");
  });

  it("DA-tls-checker-4/8: the scope note names the address family and its limits", () => {
    for (const [family, word] of [
      ["ipv4", "IPv4"],
      ["ipv6", "IPv6"],
    ] as const) {
      const note = scopeNote(family);
      expect(note).toContain(`one ${word} address`);
      expect(note).toContain("one connection");
      expect(note).toMatch(/does not test whether older TLS versions or weaker cipher suites are also enabled/);
      expect(note).toMatch(/does not mean the certificate is quantum-safe/);
    }
    expect(scopeNote(undefined)).toContain("one address");
  });

  it("DA-tls-checker-4: the grade is labelled as a grade of the negotiated connection", () => {
    expect(GRADE_LABEL).toMatch(/connection/i);
  });

  it("DA-tls-checker-3: cert_untrusted does not overclaim", () => {
    expect(REASONS.cert_untrusted).toBe(
      "A standard TLS client could not verify the certificate chain to a trusted root (this includes a missing intermediate certificate).",
    );
  });

  it("every grade reason and error code has text", () => {
    for (const r of GradeReasonSchema.options) expect(REASONS[r]).toMatch(/\S/);
    for (const e of TlsErrorCodeSchema.options) expect(ERRORS[e]).toMatch(/\S/);
  });

  it("TE-tls-checker-9: no_forward_secrecy text", () => {
    expect(REASONS.no_forward_secrecy).toMatch(/RSA key transport/);
    expect(REASONS.no_forward_secrecy).toMatch(/forward secrecy/);
  });

  it("TE-tls-checker-3 / DA-tls-checker-5: closed_after_hello names both possible causes", () => {
    expect(ERRORS.closed_after_hello).toMatch(/temporary/);
    expect(ERRORS.closed_after_hello).toMatch(/post-quantum/);
    expect(ERRORS.closed_after_hello).not.toMatch(/not TLS|did not complete a TLS handshake/);
  });

  it("TE-tls-checker-1: no_common_params says what was refused", () => {
    expect(ERRORS.no_common_params).toBe(
      "The server refused every protocol version, cipher suite and key exchange offered.",
    );
  });

  it("TE-tls-checker-4: client_cert_required is not described as a TLS failure", () => {
    expect(ERRORS.client_cert_required).toMatch(/client certificate/);
    expect(ERRORS.client_cert_required).toMatch(/not graded/);
  });
});

describe("result page copy (round 3)", () => {
  it("DA-tls-checker-9 / D-31: handshake_aborted says no grade, names the causes and does not promise a retry helps", () => {
    expect(ERRORS.handshake_aborted).toBe(
      "The TLS handshake did not complete: the server aborted it, the connection dropped, or a standard client could not handle the server's certificate or messages. No grade was given. If this happens again, the server's TLS setup is likely incompatible with standard clients.",
    );
  });


  it("RED-tls-checker-13: client_cert_required does not claim that nothing was observed", () => {
    expect(ERRORS.client_cert_required).toBe(
      "The server requires a client certificate (mutual TLS), so the handshake could not be completed. The result was not graded.",
    );
    expect(ERRORS.client_cert_required).not.toMatch(/could not be observed/);
  });

  it("TE-tls-checker-r2-9: the scope note is shown only when there is an observation", () => {
    const tls = { resolvedFamily: "ipv4" } as const;
    expect(scopeNoteFor({ tls: tls as never })).toBe(scopeNote("ipv4"));
    for (const error of ["dns_failed", "connect_failed", "not_tls", "handshake_aborted"] as const) {
      expect(scopeNoteFor({ error })).toBeNull();
    }
    expect(scopeNoteFor({ error: "not_tls", grade: "F" })).toBeNull();
  });
});

describe("result page copy (round 4)", () => {
  it("DA-tls-checker-15: not_tls also names the oversized-handshake case it is used for", () => {
    expect(ERRORS.not_tls).toBe(
      "The server on port 443 did not answer with TLS, or sent far more handshake data than a TLS client accepts (over 256 KiB).",
    );
  });

  it("SEC-tls-checker-27: cert_key_too_small names the observed weakness", () => {
    expect(ERRORS.cert_key_too_small).toBe(
      "The server's certificate uses an RSA key smaller than 1024 bits, which standard clients refuse.",
    );
    expect(ERRORS.cert_key_too_small).not.toMatch(/try again/);
  });
});

describe("checker-ui copy (D-24, D-25, D-31)", () => {
  it("D-31: no error copy for a deterministic failure promises that a retry helps", () => {
    for (const code of ["handshake_aborted", "no_common_params", "cert_key_too_small", "not_tls"] as const) {
      expect(ERRORS[code]).not.toMatch(/try again|retry/i);
    }
  });

  it("D-25: the compatibility hint lists the algorithms standard clients do not support", () => {
    for (const word of ["Brainpool", "SHA-1", "Ed448", "P-224", "DHE", "CCM", "RSA-512 on TLS 1.3", "RSA-PSS"]) {
      expect(COMPAT_HINT).toContain(word);
    }
    expect(COMPAT_HINT).toMatch(/like browsers/i);
  });

  it("D-25: the hint is shown only for no_common_params and handshake_aborted", () => {
    expect(compatHintFor({ error: "no_common_params" })).toBe(COMPAT_HINT);
    expect(compatHintFor({ error: "handshake_aborted" })).toBe(COMPAT_HINT);
    for (const error of ["dns_failed", "timeout", "not_tls", "cert_key_too_small", undefined] as const) {
      expect(compatHintFor({ error })).toBeNull();
    }
  });

  it("D-24: an ungraded result says so", () => {
    expect(NO_GRADE).toBe("No grade");
  });
});
