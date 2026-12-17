//go:build go1.27

package checker

// Round-2 adversarial tests (test-engineer). NOT part of the build: run them with an overlay,
// so the source tree is never touched:
//
//   cd workers/tls && go test -overlay <overlay.json> -race -count=1 -run TestR2Adv -v ./internal/checker/
//
// where overlay.json maps internal/checker/zz_r2_adversarial_test.go to this file (see
// .reviews/tls-checker/round-2/test-engineer.md "How to run").
//
// Convention: a test asserts the behaviour the plan/ADR/fix list promises. A FAIL is a finding.

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"quantumready/workers/tls/internal/trust"
)

func mustAnchors(t *testing.T, c *x509.Certificate) *trust.Anchors {
	t.Helper()
	a, err := trust.FromCerts(c)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// ---------------------------------------------------------------------------------------------
// helpers

func r2Leaf(t *testing.T, ca *testCA, key crypto.Signer, sigAlg x509.SignatureAlgorithm) tls.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial.Add(1)), Subject: pkix.Name{CommonName: host}, DNSNames: []string{host},
		NotBefore: testNow.Add(-24 * time.Hour), NotAfter: testNow.Add(90 * 24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		SignatureAlgorithm: sigAlg,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, key.Public(), ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// alertServer reads the ClientHello and answers with one fatal TLS alert record.
func alertServer(t *testing.T, desc byte) *testServer {
	return startRaw(t, func(c net.Conn) {
		_, _ = c.Read(make([]byte, 8192))
		_, _ = c.Write([]byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, desc})
	})
}

// dropConn lets the real crypto/tls server run, but closes the TCP connection as soon as the
// server tries to READ again after it has WRITTEN its first flight (a load balancer or a
// crashing server dropping the connection mid-handshake).
type dropConn struct {
	net.Conn
	wrote atomic.Bool
}

func (d *dropConn) Write(p []byte) (int, error) { d.wrote.Store(true); return d.Conn.Write(p) }
func (d *dropConn) Read(p []byte) (int, error) {
	if d.wrote.Load() {
		_ = d.Conn.Close()
		return 0, net.ErrClosed
	}
	return d.Conn.Read(p)
}

// truncConn writes only the first n bytes the server ever sends, then closes.
type truncConn struct {
	net.Conn
	left int
}

func (c *truncConn) Write(p []byte) (int, error) {
	if c.left <= 0 {
		_ = c.Conn.Close()
		return 0, net.ErrClosed
	}
	q := p
	if len(q) > c.left {
		q = q[:c.left]
	}
	n, err := c.Conn.Write(q)
	c.left -= n
	if c.left <= 0 {
		_ = c.Conn.Close()
	}
	return len(p), err
}

// ---------------------------------------------------------------------------------------------
// Unusual certificate algorithms

// Go 1.27 negotiates ML-DSA certificates in TLS 1.3. A server with a PQ certificate is exactly
// what the product wants to reward; it must be observed (ML-DSA, ML-DSA-65), never "not TLS".
func TestR2Adv_MLDSALeafIsObserved(t *testing.T) {
	for _, p := range []struct {
		name   string
		params mldsa.Parameters
		sig    string
	}{{"44", mldsa.MLDSA44(), "ML-DSA-44"}, {"65", mldsa.MLDSA65(), "ML-DSA-65"}, {"87", mldsa.MLDSA87(), "ML-DSA-87"}} {
		t.Run(p.name, func(t *testing.T) {
			caKey, err := mldsa.GenerateKey(p.params)
			if err != nil {
				t.Fatal(err)
			}
			tmpl := &x509.Certificate{
				SerialNumber: big.NewInt(serial.Add(1)), Subject: pkix.Name{CommonName: "QR ML-DSA CA"},
				NotBefore: testNow.Add(-time.Hour * 24), NotAfter: testNow.Add(time.Hour * 24 * 365),
				IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
			}
			der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, caKey.Public(), caKey)
			if err != nil {
				t.Skipf("x509 cannot create ML-DSA cert here: %v", err)
			}
			caCert, _ := x509.ParseCertificate(der)
			ca := &testCA{cert: caCert, key: caKey}
			ca.pool = mustAnchors(t, caCert)
			leafKey, _ := mldsa.GenerateKey(p.params)
			cfg := baseServerConfig(r2Leaf(t, ca, leafKey, 0))
			cfg.MinVersion = tls.VersionTLS13
			srv := startTLS(t, cfg)
			res, _ := run(t, srv, ca.pool, nil)
			o := res.Observation
			if o == nil {
				t.Fatalf("ML-DSA-%s server not observed: error %q", p.name, res.Error)
			}
			if o.Cert.PublicKeyAlgorithm != "ML-DSA" || o.Cert.SignatureAlgorithm != p.sig || !o.Cert.ChainValid {
				t.Fatalf("%+v", o.Cert)
			}
			t.Logf("ML-DSA-%s observed: keySizeBits=%d", p.name, o.Cert.KeySizeBits)
		})
	}
}

// An ML-DSA leaf on a server whose max version is TLS 1.2: ML-DSA is TLS 1.3 only, so the
// handshake cannot complete. It must not be labelled "refused every version/suite/group".
func TestR2Adv_MLDSALeafTLS12OnlyOutcome(t *testing.T) {
	caKey, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial.Add(1)), Subject: pkix.Name{CommonName: "QR ML-DSA CA"},
		NotBefore: testNow.Add(-24 * time.Hour), NotAfter: testNow.Add(365 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, caKey.Public(), caKey)
	if err != nil {
		t.Skip(err)
	}
	caCert, _ := x509.ParseCertificate(der)
	ca := &testCA{cert: caCert, key: caKey, pool: mustAnchors(t, caCert)}
	leafKey, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	cfg := baseServerConfig(r2Leaf(t, ca, leafKey, 0))
	cfg.MaxVersion = tls.VersionTLS12
	srv := startTLS(t, cfg)
	res, _ := run(t, srv, ca.pool, nil)
	t.Logf("ML-DSA leaf, TLS1.2-only server -> obs=%v err=%q", res.Observation != nil, res.Error)
}

func TestR2Adv_ECDSALargeCurvesAndRSAPSS(t *testing.T) {
	ca := newCA(t, "ecdsa256")
	for _, c := range []struct {
		name    string
		curve   elliptic.Curve
		wantBit int
		wantSig string
		sig     x509.SignatureAlgorithm
	}{
		{"p384", elliptic.P384(), 384, "ECDSA-SHA256", x509.ECDSAWithSHA256},
		{"p521", elliptic.P521(), 521, "ECDSA-SHA256", x509.ECDSAWithSHA256},
	} {
		t.Run(c.name, func(t *testing.T) {
			k, _ := ecdsa.GenerateKey(c.curve, rand.Reader)
			srv := startTLS(t, baseServerConfig(r2Leaf(t, ca, k, c.sig)))
			res, _ := run(t, srv, ca.pool, nil)
			if res.Observation == nil || res.Observation.Cert.KeySizeBits != c.wantBit || res.Observation.Cert.SignatureAlgorithm != c.wantSig {
				t.Fatalf("%+v", res)
			}
		})
	}
	t.Run("rsapss-sha256 issued by RSA CA", func(t *testing.T) {
		rsaCA := newCA(t, "rsa2048")
		k := newKey(t, "rsa2048")
		srv := startTLS(t, baseServerConfig(r2Leaf(t, rsaCA, k, x509.SHA256WithRSAPSS)))
		res, _ := run(t, srv, rsaCA.pool, nil)
		if res.Observation == nil || res.Observation.Cert.SignatureAlgorithm != "SHA256-RSAPSS" || !res.Observation.Cert.ChainValid {
			t.Fatalf("%+v", res)
		}
	})
}

// ---------------------------------------------------------------------------------------------
// Fix 2c: no_common_params must mean "refused every version, cipher suite and group".

// Alerts that DO mean "no common parameters".
func TestR2Adv_ParameterAlertsAreNoCommonParams(t *testing.T) {
	ca := newCA(t, "ecdsa256")
	for _, d := range []byte{40 /*handshake_failure*/, 70 /*protocol_version*/, 71 /*insufficient_security*/} {
		srv := alertServer(t, d)
		res, fn := run(t, srv, ca.pool, nil)
		if res.Error != ErrNoCommonParams {
			t.Errorf("alert %d: got %q", d, res.Error)
		}
		if srv.accepted.Load() != 1 || fn.dials.Load() != 1 {
			t.Errorf("alert %d: more than one connection", d)
		}
	}
}

// Alerts that do NOT mean "refused every version, cipher suite and key exchange". They are
// still reported as no_common_params, graded F, and shown with that text (ERRORS map).
// decode_error / illegal_parameter are what a PQ-intolerant stack typically sends back to a
// 1.2 KB X25519MLKEM768 key share; unrecognized_name is a SNI vhost miss; internal_error is a
// server fault; access_denied is an ACL. None is a statement about supported parameters.
func TestR2Adv_NonParameterAlertsAreNotNoCommonParams(t *testing.T) {
	ca := newCA(t, "ecdsa256")
	for name, d := range map[string]byte{
		"decode_error": 50, "illegal_parameter": 47, "unrecognized_name": 112, "internal_error": 80, "access_denied": 49,
	} {
		t.Run(name, func(t *testing.T) {
			srv := alertServer(t, d)
			res, _ := run(t, srv, ca.pool, nil)
			if res.Error == ErrNoCommonParams {
				t.Errorf("alert %s(%d) -> %q: graded F with 'refused every protocol version, cipher suite and key exchange'", name, d, res.Error)
			}
		})
	}
}

// ---------------------------------------------------------------------------------------------
// Servers that drop mid-handshake (after sending valid TLS bytes).

// TLS 1.2: server sends ServerHello..ServerHelloDone (certificate included), then the
// connection drops before its Finished. This is a transient failure exactly like
// closed_after_hello, but it is reported as not_tls (graded F, "did not complete a TLS
// handshake", plan §3: not_tls = "non-TLS bytes or read cap").
func TestR2Adv_DropAfterServerFlightIsNotGradedNotTLS(t *testing.T) {
	ca := newCA(t, "ecdsa256")
	cfg := baseServerConfig(ca.issue(t, certSpec{}))
	cfg.MaxVersion = tls.VersionTLS12
	srv := startRaw(t, func(c net.Conn) {
		_ = tls.Server(&dropConn{Conn: c}, cfg).Handshake()
	})
	res, fn := run(t, srv, ca.pool, nil)
	t.Logf("TLS1.2 drop after server flight -> err=%q", res.Error)
	if srv.accepted.Load() != 1 || fn.dials.Load() != 1 {
		t.Fatalf("one handshake per check violated")
	}
	if res.Error == ErrNotTLS || res.Error == ErrNoCommonParams {
		t.Fatalf("valid TLS server that dropped mid-handshake graded F as %q", res.Error)
	}
}

// Server sends the first 60 bytes of a valid ServerHello and drops.
func TestR2Adv_TruncatedServerHelloIsNotGradedNotTLS(t *testing.T) {
	ca := newCA(t, "ecdsa256")
	cfg := baseServerConfig(ca.issue(t, certSpec{}))
	srv := startRaw(t, func(c net.Conn) {
		_ = tls.Server(&truncConn{Conn: c, left: 60}, cfg).Handshake()
	})
	res, _ := run(t, srv, ca.pool, nil)
	t.Logf("truncated ServerHello -> err=%q", res.Error)
	if res.Error == ErrNotTLS {
		t.Fatalf("valid-but-truncated ServerHello graded F as not_tls")
	}
}

// TLS 1.3: the server's whole flight arrives, the client completes, the drop happens after.
// Expect an observation (the client had everything it needed).
func TestR2Adv_TLS13DropAfterServerFlightStillObserved(t *testing.T) {
	ca := newCA(t, "ecdsa256")
	cfg := baseServerConfig(ca.issue(t, certSpec{}))
	srv := startRaw(t, func(c net.Conn) {
		_ = tls.Server(&dropConn{Conn: c}, cfg).Handshake()
	})
	res, _ := run(t, srv, ca.pool, nil)
	if res.Observation == nil {
		t.Fatalf("TLS 1.3 drop after server flight: %q", res.Error)
	}
}

// ---------------------------------------------------------------------------------------------
// Timeouts

func TestR2Adv_ServerHelloThenStallIsTimeout(t *testing.T) {
	ca := newCA(t, "ecdsa256")
	cfg := baseServerConfig(ca.issue(t, certSpec{}))
	cfg.MaxVersion = tls.VersionTLS12
	srv := startRaw(t, func(c net.Conn) {
		// let the server write its flight, then hang (never read the client's reply)
		_ = tls.Server(&stallConn{Conn: c}, cfg).Handshake()
	})
	start := time.Now()
	res, _ := run(t, srv, ca.pool, func(o *Options) { o.HandshakeTimeout = 400 * time.Millisecond })
	if res.Error != ErrTimeout {
		t.Fatalf("got %q", res.Error)
	}
	if time.Since(start) > 3*time.Second {
		t.Fatalf("handshake timeout not honoured: %v", time.Since(start))
	}
}

type stallConn struct {
	net.Conn
	wrote atomic.Bool
}

func (s *stallConn) Write(p []byte) (int, error) { s.wrote.Store(true); return s.Conn.Write(p) }
func (s *stallConn) Read(p []byte) (int, error) {
	if s.wrote.Load() {
		time.Sleep(2 * time.Second)
		return 0, net.ErrClosed
	}
	return s.Conn.Read(p)
}

// ---------------------------------------------------------------------------------------------
// IPv6 family and one-handshake invariant on every new outcome.

func TestR2Adv_IPv6FamilyReported(t *testing.T) {
	ln, err := net.Listen("tcp", "[::1]:0")
	if err != nil {
		t.Skip("no IPv6 loopback")
	}
	_ = ln.Close()
	ca := newCA(t, "ecdsa256")
	cfg := baseServerConfig(ca.issue(t, certSpec{}))
	ln6, err := net.Listen("tcp", "[::1]:0")
	if err != nil {
		t.Skip(err)
	}
	go func() {
		c, err := ln6.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_ = tls.Server(c, cfg).Handshake()
	}()
	defer ln6.Close()
	fn := &fakeNet{ap: netip.MustParseAddrPort(ln6.Addr().String())}
	res := Check(context.Background(), host, Options{Network: fn, Roots: ca.pool, Now: func() time.Time { return testNow }})
	if res.Observation == nil || res.Observation.ResolvedFamily != "ipv6" {
		t.Fatalf("%+v", res)
	}
}

func TestR2Adv_OneConnectionForEveryNewOutcome(t *testing.T) {
	ca := newCA(t, "ecdsa256")
	cases := map[string]*testServer{
		"closed_after_hello": startRaw(t, func(net.Conn) {}),
		"no_common_params":   alertServer(t, 40),
	}
	mtls := baseServerConfig(ca.issue(t, certSpec{}))
	mtls.MaxVersion = tls.VersionTLS12
	mtls.ClientAuth = tls.RequireAnyClientCert
	cases["client_cert_required"] = startTLS(t, mtls)
	for want, srv := range cases {
		res, fn := run(t, srv, ca.pool, nil)
		if string(res.Error) != want {
			t.Errorf("%s: got %q", want, res.Error)
		}
		time.Sleep(50 * time.Millisecond)
		if srv.accepted.Load() != 1 || fn.dials.Load() != 1 || fn.resolves.Load() != 1 {
			t.Errorf("%s: accepted=%d dials=%d resolves=%d", want, srv.accepted.Load(), fn.dials.Load(), fn.resolves.Load())
		}
	}
}

// Optional client-cert request (TLS 1.2) followed by an unrelated failure is reported as
// client_cert_required (ungraded) because the flag wins over everything after the read cap
// and timeout. A server that merely ASKS for a cert and then sends a non-TLS/garbage byte
// stream escapes grading entirely.
func TestR2Adv_ClientCertFlagMasksOtherFailures(t *testing.T) {
	ca := newCA(t, "ecdsa256")
	cfg := baseServerConfig(ca.issue(t, certSpec{}))
	cfg.MaxVersion = tls.VersionTLS12
	cfg.ClientAuth = tls.RequestClientCert // optional: accepts no certificate
	srv := startRaw(t, func(c net.Conn) {
		_ = tls.Server(&dropConn{Conn: c}, cfg).Handshake()
	})
	res, _ := run(t, srv, ca.pool, nil)
	t.Logf("optional client-cert request then drop -> %q", res.Error)
	if res.Error == ErrClientCertRequired {
		t.Logf("NOTE: reported as client_cert_required although the server accepts no certificate")
	}
}

// ClientHello size: record how large our single ClientHello is (DA-5 context). Not a pass/fail.
func TestR2Adv_ClientHelloSize(t *testing.T) {
	ca := newCA(t, "ecdsa256")
	var size atomic.Int64
	srv := startRaw(t, func(c net.Conn) {
		buf := make([]byte, 16384)
		_ = c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		total := 0
		for {
			n, err := c.Read(buf)
			total += n
			if err != nil {
				break
			}
		}
		size.Store(int64(total))
	})
	_, _ = run(t, srv, ca.pool, func(o *Options) { o.HandshakeTimeout = 700 * time.Millisecond })
	time.Sleep(100 * time.Millisecond)
	t.Logf("ClientHello bytes on the wire: %d", size.Load())
}

// alertAfterFlightConn: the real TLS 1.2 server sends its flight (incl. certificate); when it
// next reads, it instead sends a plaintext fatal alert and closes.
type alertAfterFlightConn struct {
	net.Conn
	wrote atomic.Bool
}

func (a *alertAfterFlightConn) Write(p []byte) (int, error) { a.wrote.Store(true); return a.Conn.Write(p) }
func (a *alertAfterFlightConn) Read(p []byte) (int, error) {
	if a.wrote.Load() {
		_, _ = a.Conn.Write([]byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 40})
		_ = a.Conn.Close()
		return 0, net.ErrClosed
	}
	return a.Conn.Read(p)
}

// Fix 2c says "alert BEFORE the server certificate". An alert after the certificate must not
// be reported as no_common_params. (Kills mutation: dropping `&& !f.certSeen` in
// classifyHandshake, which no builder test catches.)
func TestR2Adv_AlertAfterCertificateIsNotNoCommonParams(t *testing.T) {
	ca := newCA(t, "ecdsa256")
	cfg := baseServerConfig(ca.issue(t, certSpec{}))
	cfg.MaxVersion = tls.VersionTLS12
	srv := startRaw(t, func(c net.Conn) {
		_ = tls.Server(&alertAfterFlightConn{Conn: c}, cfg).Handshake()
	})
	res, _ := run(t, srv, ca.pool, nil)
	t.Logf("alert after certificate -> %q", res.Error)
	if res.Error == ErrNoCommonParams {
		t.Fatalf("alert after the certificate reported as no_common_params")
	}
}
