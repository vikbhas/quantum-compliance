package checker

// Round-4 regression tests; each name carries the review finding ID it covers
// (.reviews/tls-checker/round-3/verdict.md, fixes 1 and 2).
// Identifiers carry an r4 prefix so the reviewers' overlay test files still compile next to it.

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"
)

// r4SyntheticRSAPub returns a syntactically valid RSA public key with an exact bit length.
// It is a detection INPUT only (tls.cert.weak-key): nothing is encrypted or verified with it
// here, and it is built by hand because rsa.GenerateKey refuses < 1024 bits by default.
func r4SyntheticRSAPub(bits int) *rsa.PublicKey {
	n := make([]byte, bits/8)
	_, _ = rand.Read(n)
	n[0] |= 0x80
	n[len(n)-1] |= 1
	return &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: 65537}
}

// r4LeafWithPub issues a leaf for `host` that carries an arbitrary public key.
func r4LeafWithPub(t *testing.T, ca *testCA, pub any) []byte {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial.Add(1)), Subject: pkix.Name{CommonName: host}, DNSNames: []string{host},
		NotBefore: testNow.Add(-24 * time.Hour), NotAfter: testNow.Add(60 * 24 * time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, pub, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// r4SubKiloBitServer starts a server whose leaf carries an RSA key of `bits` bits. The server
// signs with an unrelated RSA-2048 key; our client refuses the leaf key size first.
func r4SubKiloBitServer(t *testing.T, ca *testCA, bits int, maxV, suite uint16, clientAuth tls.ClientAuthType) *testServer {
	t.Helper()
	der := r4LeafWithPub(t, ca, r4SyntheticRSAPub(bits))
	cfg := baseServerConfig(tls.Certificate{Certificate: [][]byte{der}, PrivateKey: newKey(t, "rsa2048")})
	cfg.MaxVersion = maxV
	if suite != 0 {
		cfg.CipherSuites = []uint16{suite}
	}
	cfg.ClientAuth = clientAuth
	return startTLS(t, cfg)
}

func r4AssertOneHandshake(t *testing.T, srv *testServer, fn *fakeNet) {
	t.Helper()
	if fn.resolves.Load() != 1 || fn.dials.Load() != 1 || srv.accepted.Load() != 1 {
		t.Fatalf("one handshake violated: resolves=%d dials=%d accepted=%d", fn.resolves.Load(), fn.dials.Load(), srv.accepted.Load())
	}
}

// SEC-tls-checker-27 (+TE-r3-1, RED-17): an RSA leaf under 1024 bits is positively observed in
// VerifyConnection before crypto/tls refuses to use it, so it is the graded cert_key_too_small,
// not the ungraded handshake_aborted.
func TestSEC27_SubKiloBitRSALeafIsCertKeyTooSmall(t *testing.T) {
	ca := newCA(t, "ecdsa256")
	for _, bits := range []int{512, 768} {
		for _, c := range []struct {
			name  string
			maxV  uint16
			suite uint16
		}{
			{"tls12-ecdhe-rsa", tls.VersionTLS12, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256},
			{"tls12-rsa-kex", tls.VersionTLS12, tls.TLS_RSA_WITH_AES_128_GCM_SHA256},
			{"tls13", tls.VersionTLS13, 0},
		} {
			t.Run(fmt.Sprintf("rsa%d-%s", bits, c.name), func(t *testing.T) {
				srv := r4SubKiloBitServer(t, ca, bits, c.maxV, c.suite, tls.NoClientCert)
				res, fn := run(t, srv, ca.pool, nil)
				if res.Observation != nil || res.Error != ErrCertKeyTooSmall {
					t.Fatalf("got %+v, want error %q", res, ErrCertKeyTooSmall)
				}
				r4AssertOneHandshake(t, srv, fn)
				if bits == 768 && c.name == "tls13" {
					checkGolden(t, "rsa-768-leaf", res)
				}
			})
		}
	}
}

// SEC-tls-checker-27 / DA-tls-checker-14: in TLS 1.2 our client answers a CertificateRequest
// (rule 3's fact) before RSA key transport fails on the small key. The new rule sits above
// rule 3, so an mTLS-requesting RSA-kex server cannot escape as client_cert_required.
func TestSEC27_RSAKexWithRequestClientCertIsCertKeyTooSmall(t *testing.T) {
	ca := newCA(t, "ecdsa256")
	for _, bits := range []int{512, 768} {
		t.Run(fmt.Sprintf("rsa%d", bits), func(t *testing.T) {
			srv := r4SubKiloBitServer(t, ca, bits, tls.VersionTLS12, tls.TLS_RSA_WITH_AES_128_GCM_SHA256, tls.RequestClientCert)
			res, fn := run(t, srv, ca.pool, nil)
			if res.Observation != nil || res.Error != ErrCertKeyTooSmall {
				t.Fatalf("got %+v, want error %q", res, ErrCertKeyTooSmall)
			}
			r4AssertOneHandshake(t, srv, fn)
		})
	}
}

// SEC-tls-checker-27 controls: an RSA-1024 leaf and an ECDSA P-256 leaf are still observed
// (the grader gives RSA-1024 F weak_key from the observation).
func TestSEC27_ControlsAreStillObserved(t *testing.T) {
	ca := newCA(t, "ecdsa256")
	for _, c := range []struct {
		key  string
		alg  string
		bits int
	}{{"rsa1024", "RSA", 1024}, {"ecdsa256", "ECDSA", 256}} {
		for _, maxV := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
			t.Run(fmt.Sprintf("%s-0x%04x", c.key, maxV), func(t *testing.T) {
				cfg := baseServerConfig(ca.issue(t, certSpec{key: c.key}))
				cfg.MaxVersion = maxV
				srv := startTLS(t, cfg)
				res, fn := run(t, srv, ca.pool, nil)
				if res.Observation == nil {
					t.Fatalf("got %+v, want an observation", res)
				}
				if got := res.Observation.Cert; got.PublicKeyAlgorithm != c.alg || got.KeySizeBits != c.bits {
					t.Fatalf("cert = %+v", got)
				}
				r4AssertOneHandshake(t, srv, fn)
			})
		}
	}
}

// SEC-tls-checker-27: the fact is the leaf's RSA modulus size, 0 for any non-RSA leaf.
func TestSEC27_LeafRSABits(t *testing.T) {
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name  string
		certs []*x509.Certificate
		want  int
	}{
		{"none", nil, 0},
		{"rsa768", []*x509.Certificate{{PublicKey: r4SyntheticRSAPub(768)}}, 768},
		{"rsa512 leaf, rsa2048 intermediate", []*x509.Certificate{{PublicKey: r4SyntheticRSAPub(512)}, {PublicKey: r4SyntheticRSAPub(2048)}}, 512},
		{"ecdsa", []*x509.Certificate{{PublicKey: &ec.PublicKey}}, 0},
		{"nil rsa key", []*x509.Certificate{{PublicKey: (*rsa.PublicKey)(nil)}}, 0},
		{"rsa key without modulus", []*x509.Certificate{{PublicKey: &rsa.PublicKey{}}}, 0},
	} {
		if got := leafRSABits(tls.ConnectionState{PeerCertificates: c.certs}); got != c.want {
			t.Errorf("%s: got %d, want %d", c.name, got, c.want)
		}
	}
}

// SEC-tls-checker-27: the rule is keyed on the recorded fact, not on crypto/tls error text,
// and sits after rule 2 (timeout) and before rule 3 (client_cert_required).
func TestSEC27_ClassifyOrder(t *testing.T) {
	tlsBytes := func() *cappedConn {
		c := newCappedConn(nil, DefaultMaxReadBytes)
		c.written.Store(100)
		c.remaining.Add(-5) // five TLS bytes were read
		c.first, c.nfirst = [3]byte{0x16, 0x03, 0x03}, 3
		return c
	}
	other := errors.New("some unrelated error text")
	for _, c := range []struct {
		name string
		f    handshakeFacts
		want ErrorCode
	}{
		{"rsa768 seen", handshakeFacts{certSeen: true, leafRSABits: 768}, ErrCertKeyTooSmall},
		{"rsa1023 seen", handshakeFacts{certSeen: true, leafRSABits: 1023}, ErrCertKeyTooSmall},
		{"rsa768 seen, client cert requested", handshakeFacts{certSeen: true, leafRSABits: 768, clientCertRequested: true}, ErrCertKeyTooSmall},
		{"rsa1024 seen", handshakeFacts{certSeen: true, leafRSABits: 1024}, ErrHandshakeAborted},
		{"not rsa", handshakeFacts{certSeen: true}, ErrHandshakeAborted},
		{"bits without certSeen", handshakeFacts{leafRSABits: 768}, ErrHandshakeAborted},
	} {
		if got := classifyHandshake(other, tlsBytes(), t.Context(), c.f); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
	// Rule 2 stays above the new rule.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got := classifyHandshake(errors.New("x"), tlsBytes(), ctx, handshakeFacts{certSeen: true, leafRSABits: 768}); got != ErrTimeout {
		t.Errorf("timeout must win over cert_key_too_small, got %q", got)
	}
}

// TE-tls-checker-r3-2: only the 262144-byte certificate-message limit is the cert-chain bomb.
// The 65536-byte limit for every other handshake message is a client limit, not a server fact.
func TestTE_r3_2_OnlyCertificateMessageLimitIsOversized(t *testing.T) {
	for msg, want := range map[string]bool{
		"tls: handshake message of length 358400 bytes exceeds maximum of 262144 bytes": true,
		"tls: handshake message of length 65540 bytes exceeds maximum of 65536 bytes":   false,
		"tls: handshake message of length 70000 bytes exceeds maximum of 65536 bytes":   false,
	} {
		if got := isOversizedHandshakeMessage(errors.New(msg)); got != want {
			t.Errorf("%q: got %v, want %v", msg, got, want)
		}
	}
}

// r4CAPoolOfSize builds a client-CA pool whose certificate_authorities list (2-byte length per
// DistinguishedName + DER) totals exactly `want` bytes (want <= 65535 keeps it well formed).
func r4CAPoolOfSize(t *testing.T, want int) *x509.CertPool {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	mk := func(i, n int) *x509.Certificate {
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(int64(i + 1)), Subject: pkix.Name{CommonName: strings.Repeat("X", n)},
			NotBefore: testNow.Add(-time.Hour), NotAfter: testNow.Add(time.Hour),
			IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, k.Public(), k)
		if err != nil {
			t.Fatal(err)
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	pool := x509.NewCertPool()
	total, i := 0, 0
	for ; want-total > 300; i++ {
		c := mk(i, 100)
		pool.AddCert(c)
		total += len(c.RawSubject) + 2
	}
	for n := 1; n < 400; n++ {
		if c := mk(i, n); total+len(c.RawSubject)+2 == want {
			pool.AddCert(c)
			return pool
		}
	}
	t.Fatalf("could not tune the CA list to %d bytes (have %d)", want, total)
	return nil
}

// TE-tls-checker-r3-2: a working TLS 1.2 server that optionally requests a client certificate
// with a 65,530-byte CA list sends a CertificateRequest above crypto/tls's 64 KiB limit. That
// is not a cert-chain bomb, so it is the ungraded handshake_aborted, not not_tls (F).
func TestTE_r3_2_LargeCertificateRequestIsHandshakeAborted(t *testing.T) {
	ca := newCA(t, "ecdsa256")
	cfg := baseServerConfig(ca.issue(t, certSpec{}))
	cfg.MaxVersion = tls.VersionTLS12
	cfg.ClientAuth = tls.RequestClientCert
	cfg.ClientCAs = r4CAPoolOfSize(t, 65530)
	srv := startTLS(t, cfg)
	res, fn := run(t, srv, ca.pool, nil)
	if res.Error != ErrHandshakeAborted {
		t.Fatalf("got %+v, want %q", res, ErrHandshakeAborted)
	}
	r4AssertOneHandshake(t, srv, fn)
}
