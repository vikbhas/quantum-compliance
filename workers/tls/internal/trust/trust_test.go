package trust

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func selfSigned(t *testing.T) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "trust test root"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func pemOf(c *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
}

// DA-tls-checker-1/2: the shipped bundle is pinned by hash, parses, and is not trivially small.
func TestBundledIsPinnedAndParses(t *testing.T) {
	sum := sha256.Sum256(bundled)
	if got := hex.EncodeToString(sum[:]); got != BundledSHA256 {
		t.Fatalf("mozilla-roots.pem sha256 = %s, want %s (update BundledSHA256 and ADR 0002 together)", got, BundledSHA256)
	}
	a, err := Bundled()
	if err != nil {
		t.Fatal(err)
	}
	if a.Len() != BundledCount || a.Len() < 100 {
		t.Fatalf("bundled roots = %d, want %d", a.Len(), BundledCount)
	}
	if a.Pool() == nil {
		t.Fatal("nil pool")
	}
}

func TestFromPEMRejectsEmptyAndGarbage(t *testing.T) {
	good := pemOf(selfSigned(t))
	cases := map[string][]byte{
		"nil":            nil,
		"empty":          {},
		"whitespace":     []byte("\n  \n"),
		"no pem":         []byte("not a certificate"),
		"wrong type":     pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte{1, 2, 3}}),
		"bad der":        pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{1, 2, 3}}),
		"good + bad der": append(append([]byte{}, good...), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{9}})...),
		"good + key":     append(append([]byte{}, good...), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte{9}})...),
		"trailing junk":  append(append([]byte{}, good...), []byte("-----BEGIN CERTIFICATE-----\nAAAA")...),
	}
	for name, b := range cases {
		if a, err := FromPEM(b); err == nil {
			t.Errorf("%s: accepted (%d roots)", name, a.Len())
		}
	}
}

func TestFromPEMValid(t *testing.T) {
	c1, c2 := selfSigned(t), selfSigned(t)
	a, err := FromPEM(append(pemOf(c1), pemOf(c2)...))
	if err != nil {
		t.Fatal(err)
	}
	if a.Len() != 2 {
		t.Fatalf("len %d", a.Len())
	}
	if _, err := c1.Verify(x509.VerifyOptions{Roots: a.Pool()}); err != nil {
		t.Fatalf("root not trusted: %v", err)
	}
}

func TestFromCerts(t *testing.T) {
	if _, err := FromCerts(); err == nil {
		t.Fatal("empty accepted")
	}
	if _, err := FromCerts(nil); err == nil {
		t.Fatal("nil cert accepted")
	}
	a, err := FromCerts(selfSigned(t))
	if err != nil || a.Len() != 1 {
		t.Fatalf("%v %v", a, err)
	}
}

func TestLoadFile(t *testing.T) {
	dir := t.TempDir()
	if _, err := LoadFile(filepath.Join(dir, "missing.pem")); err == nil {
		t.Fatal("missing file accepted")
	}
	empty := filepath.Join(dir, "empty.pem")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFile(empty); err == nil {
		t.Fatal("empty file accepted")
	}
	if _, err := LoadFile("relative.pem"); err == nil || !strings.Contains(err.Error(), "absolute") {
		t.Fatalf("relative path: %v", err)
	}
	good := filepath.Join(dir, "good.pem")
	if err := os.WriteFile(good, pemOf(selfSigned(t)), 0o600); err != nil {
		t.Fatal(err)
	}
	a, err := LoadFile(good)
	if err != nil || a.Len() != 1 {
		t.Fatalf("%v %v", a, err)
	}
	big := filepath.Join(dir, "big.pem")
	if err := os.WriteFile(big, make([]byte, maxBundleBytes+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFile(big); err == nil {
		t.Fatal("oversized bundle accepted")
	}
}

// A nil or zero Anchors is never usable: Pool() is nil and Len() is 0, so callers refuse it.
func TestNilAndZeroAnchors(t *testing.T) {
	var a *Anchors
	if a.Pool() != nil || a.Len() != 0 || a.Usable() {
		t.Fatal("nil anchors usable")
	}
	z := &Anchors{}
	if z.Pool() != nil || z.Len() != 0 || z.Usable() {
		t.Fatal("zero anchors usable")
	}
	ok, _ := FromCerts(selfSigned(t))
	if !ok.Usable() {
		t.Fatal("valid anchors unusable")
	}
}

func TestLoadDefaultsToBundled(t *testing.T) {
	a, err := Load("")
	if err != nil || a.Len() != BundledCount {
		t.Fatalf("%v %v", a.Len(), err)
	}
	if _, err := Load(filepath.Join(t.TempDir(), "missing.pem")); err == nil {
		t.Fatal("missing override accepted")
	}
}
