package checker

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"testing"
)

func TestVersionName(t *testing.T) {
	for v, want := range map[uint16]string{tls.VersionTLS10: "1.0", tls.VersionTLS11: "1.1", tls.VersionTLS12: "1.2", tls.VersionTLS13: "1.3", 0x0300: ""} {
		if got := versionName(v); got != want {
			t.Errorf("versionName(%x) = %q", v, got)
		}
	}
}

func TestKexGroupName(t *testing.T) {
	cases := map[tls.CurveID]string{
		tls.X25519MLKEM768: "X25519MLKEM768", tls.SecP256r1MLKEM768: "SecP256r1MLKEM768",
		tls.SecP384r1MLKEM1024: "SecP384r1MLKEM1024", tls.X25519: "X25519", tls.CurveP256: "P-256",
		tls.CurveP384: "P-384", tls.CurveP521: "P-521", 0: "none", tls.CurveID(514): "MLKEM1024" /* TE-tls-checker-2 */, 9999: "unknown",
	}
	for id, want := range cases {
		if got := kexGroupName(id); got != want {
			t.Errorf("kexGroupName(%d) = %q, want %q", id, got, want)
		}
	}
}

func TestCurvePreferencesOfferEveryHybridFirst(t *testing.T) {
	want := []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024, tls.CurveID(514) /* MLKEM1024 */, tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521}
	if len(curvePreferences) != len(want) {
		t.Fatalf("%v", curvePreferences)
	}
	for i := range want {
		if curvePreferences[i] != want[i] {
			t.Fatalf("%v", curvePreferences)
		}
	}
}

func TestCipherSuiteName(t *testing.T) {
	if got := cipherSuiteName(tls.TLS_AES_128_GCM_SHA256); got != "TLS_AES_128_GCM_SHA256" {
		t.Fatal(got)
	}
	if got := cipherSuiteName(0xfefe); got != "unknown" {
		t.Fatal(got)
	}
}

func TestPublicKeyAndSignatureNames(t *testing.T) {
	pk := map[x509.PublicKeyAlgorithm]string{x509.RSA: "RSA", x509.ECDSA: "ECDSA", x509.Ed25519: "Ed25519", findPK("ML-DSA"): "ML-DSA", x509.DSA: "unknown", x509.UnknownPublicKeyAlgorithm: "unknown"}
	for a, want := range pk {
		if got := publicKeyAlgorithmName(a); got != want {
			t.Errorf("publicKeyAlgorithmName(%v) = %q", a, got)
		}
	}
	sig := map[x509.SignatureAlgorithm]string{
		x509.MD2WithRSA: "MD2-RSA", x509.MD5WithRSA: "MD5-RSA", x509.SHA1WithRSA: "SHA1-RSA", x509.SHA256WithRSA: "SHA256-RSA",
		x509.SHA384WithRSA: "SHA384-RSA", x509.SHA512WithRSA: "SHA512-RSA", x509.DSAWithSHA1: "DSA-SHA1", x509.DSAWithSHA256: "DSA-SHA256",
		x509.ECDSAWithSHA1: "ECDSA-SHA1", x509.ECDSAWithSHA256: "ECDSA-SHA256", x509.ECDSAWithSHA384: "ECDSA-SHA384",
		x509.ECDSAWithSHA512: "ECDSA-SHA512", x509.SHA256WithRSAPSS: "SHA256-RSAPSS", x509.SHA384WithRSAPSS: "SHA384-RSAPSS",
		x509.SHA512WithRSAPSS: "SHA512-RSAPSS", x509.PureEd25519: "Ed25519", findSig("ML-DSA-44"): "ML-DSA-44", findSig("ML-DSA-65"): "ML-DSA-65",
		findSig("ML-DSA-87"): "ML-DSA-87", x509.UnknownSignatureAlgorithm: "unknown",
	}
	for a, want := range sig {
		if got := signatureAlgorithmName(a); got != want {
			t.Errorf("signatureAlgorithmName(%v) = %q", a, got)
		}
	}
}

func findPK(name string) x509.PublicKeyAlgorithm {
	for i := 0; i < 64; i++ {
		if a := x509.PublicKeyAlgorithm(i); a.String() == name {
			return a
		}
	}
	panic("no public key algorithm " + name)
}

func findSig(name string) x509.SignatureAlgorithm {
	for i := 0; i < 64; i++ {
		if a := x509.SignatureAlgorithm(i); a.String() == name {
			return a
		}
	}
	panic("no signature algorithm " + name)
}

func TestKeySizeUnknownKeyIsZero(t *testing.T) {
	if keySizeBits(&x509.Certificate{PublicKey: "not a key"}) != 0 {
		t.Fatal("want 0")
	}
}

// The Go enums must stay in sync with the zod enums the web app parses with (threat T2):
// if Go can emit a value that zod rejects, every such check would fail as "internal".
func TestEnumsMatchSharedSchema(t *testing.T) {
	b, err := os.ReadFile("../../../../packages/shared/src/tls-check.ts")
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	var names []string
	for _, s := range tls.CipherSuites() {
		names = append(names, s.Name)
	}
	for _, s := range tls.InsecureCipherSuites() {
		names = append(names, s.Name)
	}
	names = append(names, kexGroupNames()...)
	names = append(names, signatureAlgorithmNames()...)
	names = append(names, "RSA", "ECDSA", "Ed25519", "ML-DSA", "unknown")
	for _, n := range allErrorCodes {
		names = append(names, string(n))
	}
	for _, n := range names {
		if !strings.Contains(src, `"`+n+`"`) {
			t.Errorf("%q is emitted by Go but missing from packages/shared/src/tls-check.ts", n)
		}
	}
}

func TestCappedConn(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	go func() {
		_, _ = c2.Write(make([]byte, 100))
		_ = c2.Close()
	}()
	cc := newCappedConn(c1, 64)
	n, err := io.Copy(io.Discard, cc)
	if !errors.Is(err, errReadCap) || n > 64 || !cc.exceeded.Load() {
		t.Fatalf("n=%d err=%v", n, err)
	}
}
