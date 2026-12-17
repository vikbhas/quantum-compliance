package checker

// Round-3 adversarial tests (test-engineer). Overlaid into internal/checker with
// `go test -overlay` (see run-go.sh); no application file is modified.
//
// Every test asserts the behaviour the plan/rubric REQUIRES. A failing test is a finding.

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// --- helpers ------------------------------------------------------------------------------

// rawHandshakeErr performs a plain crypto/tls client handshake with the checker's own
// cipher/curve configuration and returns the raw error, to show WHY a case fails.
func rawHandshakeErr(t *testing.T, ap string) error {
	t.Helper()
	c, err := net.DialTimeout("tcp", ap, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	return tls.Client(c, &tls.Config{
		ServerName: host, InsecureSkipVerify: true, // #nosec G402 -- test probe only
		MinVersion: tls.VersionTLS10, CurvePreferences: curvePreferences, CipherSuites: clientCipherSuites,
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &tls.Certificate{}, nil },
	}).Handshake()
}

func isGraded(code ErrorCode) bool { return code == ErrNotTLS || code == ErrNoCommonParams }

// leafWithPub issues a leaf for `host` that carries an arbitrary public key.
func leafWithPub(t *testing.T, ca *testCA, pub any) []byte {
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

// fakeRSAPub returns a syntactically valid RSA public key of `bits` bits. It never encrypts
// or verifies anything here: it is a detection INPUT (tls.cert.weak-key), built because
// rsa.GenerateKey refuses < 1024 bits (GODEBUG rsa1024min) in this process.
func fakeRSAPub(bits int) *rsa.PublicKey {
	n := make([]byte, bits/8)
	_, _ = rand.Read(n)
	n[0] |= 0x80
	n[len(n)-1] |= 1
	return &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: 65537}
}

// --- F1: an RSA < 1024-bit leaf escapes its F (tls.cert.weak-key false negative) ----------

// A server whose leaf certificate has an RSA-768 (or 512) key is an F under the rubric
// (RSA < 2048 -> weak_key). crypto/tls (rsa1024min, default since Go 1.24) refuses to use the
// key AFTER the certificate was received and VerifyConnection ran (certSeen == true), so the
// round-3 classifier now returns the UNGRADED handshake_aborted. In round 2 this was F by
// accident (fallthrough to not_tls).
func TestR3_SubRSA1024LeafMustNotBeUngraded(t *testing.T) {
	ca := newCA(t, "ecdsa256")
	serverKey := newKey(t, "rsa2048") // the server signs with this; the client rejects the leaf key size first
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
				der := leafWithPub(t, ca, fakeRSAPub(bits))
				cfg := baseServerConfig(tls.Certificate{Certificate: [][]byte{der}, PrivateKey: serverKey})
				cfg.MaxVersion = c.maxV
				if c.suite != 0 {
					cfg.CipherSuites = []uint16{c.suite}
				}
				srv := startTLS(t, cfg)
				raw := rawHandshakeErr(t, srv.addrPort().String())
				res, fn := run(t, srv, ca.pool, nil)
				t.Logf("raw crypto/tls error: %v", raw)
				t.Logf("checker result: %+v", res)
				if fn.dials.Load() != 1 {
					t.Fatalf("dials=%d", fn.dials.Load())
				}
				if res.Observation == nil && !isGraded(res.Error) {
					t.Errorf("FALSE NEGATIVE: RSA-%d leaf (rubric: F weak_key) reported as ungraded %q", bits, res.Error)
				}
			})
		}
	}
}

// Real OpenSSL servers with unusual or weak leaf keys (real-world style samples). Keys and
// certs live only in t.TempDir(). Required: a server whose leaf violates the rubric (F) is
// never reported ungraded; F is fine as an observation or a graded error code.
func TestR3_OpenSSLUnusualLeafKeys(t *testing.T) {
	ossl, err := exec.LookPath("openssl")
	if err != nil {
		t.Skip("openssl not installed")
	}
	for _, kc := range []struct {
		name   string
		newkey []string
		mustF  bool
	}{
		{"rsa768", []string{"-newkey", "rsa:768"}, true},
		{"rsa1024-control", []string{"-newkey", "rsa:1024"}, true},
		{"ec-p224", []string{"-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-224"}, true},
		{"ed448", []string{"-newkey", "ed448"}, false},
		{"ec-p256-control", []string{"-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256"}, false},
	} {
		dir := t.TempDir()
		key, crt := filepath.Join(dir, "k.pem"), filepath.Join(dir, "c.pem")
		args := append([]string{"req", "-x509"}, kc.newkey...)
		args = append(args, "-nodes", "-keyout", key, "-out", crt, "-days", "30", "-subj", "/CN="+host, "-addext", "subjectAltName=DNS:"+host)
		if out, err := exec.Command(ossl, args...).CombinedOutput(); err != nil {
			t.Logf("%s: openssl cannot make the cert: %v %s", kc.name, err, out)
			continue
		}
		for _, proto := range []string{"-tls1_2", "-tls1_3"} {
			t.Run(kc.name+proto, func(t *testing.T) {
				ln, _ := net.Listen("tcp", "127.0.0.1:0")
				port := ln.Addr().(*net.TCPAddr).Port
				_ = ln.Close()
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				cmd := exec.CommandContext(ctx, ossl, "s_server", "-accept", fmt.Sprintf("127.0.0.1:%d", port),
					"-cert", crt, "-key", key, "-cipher", "ALL:@SECLEVEL=0", "-ciphersuites",
					"TLS_AES_128_GCM_SHA256", proto, "-quiet", "-naccept", "2")
				cmd.Stdin = strings.NewReader("")
				if err := cmd.Start(); err != nil {
					t.Fatal(err)
				}
				defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
				for i := 0; i < 50; i++ {
					if c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port)); err == nil {
						_ = c.Close()
						break
					}
					time.Sleep(50 * time.Millisecond)
				}
				// the readiness probe consumed one accept; the checker gets the second
				fn := &fakeNet{ap: mustAP(t, port)}
				res := Check(context.Background(), host, Options{Network: fn, Roots: testAnchors(t), Now: func() time.Time { return testNow }})
				if res.Observation != nil {
					t.Logf("observation: %s %d bits, tls %s", res.Observation.Cert.PublicKeyAlgorithm, res.Observation.Cert.KeySizeBits, res.Observation.TLSVersion)
				} else {
					t.Logf("error: %q", res.Error)
				}
				if kc.mustF && res.Observation == nil && !isGraded(res.Error) {
					t.Errorf("FALSE NEGATIVE: OpenSSL %s server %s (rubric: F weak_key) reported as ungraded %q", kc.name, proto, res.Error)
				}
			})
		}
	}
}

func mustAP(t *testing.T, port int) netip.AddrPort {
	t.Helper()
	return netip.MustParseAddrPort(fmt.Sprintf("127.0.0.1:%d", port))
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

// --- F2: a large CertificateRequest forces a working server into F "not TLS" ---------------

// caPoolOfSize builds a client-CA pool whose certificate_authorities list (2-byte length per
// DistinguishedName + DER) totals exactly `want` bytes. The list has a 16-bit length prefix,
// so want <= 65535 keeps the CertificateRequest well formed.
func caPoolOfSize(t *testing.T, want int) (*x509.CertPool, int) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	mk := func(i int, cn string) *x509.Certificate {
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(int64(i + 1)),
			Subject: pkix.Name{
				CommonName:         cn,
				Organization:       []string{"Example Public Administration Trust Services Provider GmbH"},
				OrganizationalUnit: []string{"Qualified Client Certificates for Electronic Identification"},
				Country:            []string{"DE"},
			},
			NotBefore: testNow.Add(-time.Hour), NotAfter: testNow.Add(time.Hour),
			IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, k.Public(), k)
		if err != nil {
			t.Fatal(err)
		}
		c, _ := x509.ParseCertificate(der)
		return c
	}
	pool := x509.NewCertPool()
	total := 0
	i := 0
	for ; want-total > 600; i++ {
		c := mk(i, fmt.Sprintf("Example Federal Client Authentication Issuing CA %04d - Generation 2026", i))
		pool.AddCert(c)
		total += len(c.RawSubject) + 2
	}
	// CN-only filler entries, then one exact-size final entry.
	mkCN := func(i, n int) *x509.Certificate {
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(int64(i + 1)), Subject: pkix.Name{CommonName: strings.Repeat("X", n)},
			NotBefore: testNow.Add(-time.Hour), NotAfter: testNow.Add(time.Hour),
			IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, k.Public(), k)
		if err != nil {
			t.Fatal(err)
		}
		c, _ := x509.ParseCertificate(der)
		return c
	}
	for ; want-total > 300; i++ {
		c := mkCN(i, 100)
		pool.AddCert(c)
		total += len(c.RawSubject) + 2
	}
	for n := 1; n < 400; n++ {
		c := mkCN(i, n)
		if total+len(c.RawSubject)+2 == want {
			pool.AddCert(c)
			return pool, want
		}
	}
	t.Fatalf("could not tune CA list to %d bytes (have %d)", want, total)
	return nil, 0
}

// A healthy server that OPTIONALLY requests a client certificate (common for e-government
// and bank portals) and lists many acceptable CAs sends a CertificateRequest > 64 KiB.
// crypto/tls refuses any non-certificate handshake message > 64 KiB by its length header
// ("handshake message of length N exceeds maximum of 65536"); OpenSSL and BoringSSL accept
// up to 100 KiB. PCR-16 maps that error to rule 1 = not_tls (graded F, "did not answer with
// TLS") although the server answered with TLS (and, in TLS 1.2, its good certificate was
// already seen). Required: such a server is not graded F.
func TestR3_LargeCertificateRequestIsNotGradedNotTLS(t *testing.T) {
	ca := newCA(t, "ecdsa256")
	clientCAs, size := caPoolOfSize(t, 65530) // valid (< 65536), but the whole message is > 65536
	t.Logf("certificate_authorities list = %d bytes", size)
	for _, maxV := range []uint16{tls.VersionTLS12} {
		t.Run(fmt.Sprintf("0x%04x", maxV), func(t *testing.T) {
			cfg := baseServerConfig(ca.issue(t, certSpec{}))
			cfg.MaxVersion = maxV
			cfg.ClientAuth = tls.RequestClientCert // optional: a client without a cert is accepted
			cfg.ClientCAs = clientCAs
			srv := startTLS(t, cfg)
			raw := rawHandshakeErr(t, srv.addrPort().String())
			res, _ := run(t, srv, ca.pool, nil)
			t.Logf("raw crypto/tls error: %v", raw)
			t.Logf("checker result: %+v", res)
			if ossl, err := exec.LookPath("openssl"); err == nil {
				proto := "-tls1_2"
				if maxV == tls.VersionTLS13 {
					proto = "-tls1_3"
				}
				cmd := exec.Command(ossl, "s_client", "-connect", srv.addrPort().String(), "-servername", host, proto, "-brief")
				cmd.Stdin = strings.NewReader("")
				out, err := cmd.CombinedOutput()
				t.Logf("openssl s_client (err=%v):\n%s", err, out)
			}
			if res.Error == ErrNotTLS {
				t.Errorf("FALSE POSITIVE: working TLS server with an optional client-cert request (CertificateRequest %d B) graded F not_tls", size)
			}
		})
	}
}

// --- Classification samples (real-world style) ----------------------------------------------

func replyServer(t *testing.T, chunks ...[]byte) *testServer {
	t.Helper()
	return startRaw(t, func(c net.Conn) {
		_, _ = c.Read(make([]byte, 8192))
		for _, ch := range chunks {
			_, _ = c.Write(ch)
			time.Sleep(20 * time.Millisecond)
		}
		time.Sleep(50 * time.Millisecond)
	})
}

func tls12ServerHello(suite uint16, version uint16, exts []byte) []byte {
	body := []byte{byte(version >> 8), byte(version)}
	body = append(body, make([]byte, 32)...)
	body = append(body, 0x00, byte(suite>>8), byte(suite), 0x00)
	if exts != nil {
		body = append(body, byte(len(exts)>>8), byte(len(exts)))
		body = append(body, exts...)
	}
	hs := append([]byte{0x02, 0x00, byte(len(body) >> 8), byte(len(body))}, body...)
	return append([]byte{0x16, 0x03, 0x03, byte(len(hs) >> 8), byte(len(hs))}, hs...)
}

func TestR3_ClassificationSamples(t *testing.T) {
	ca := newCA(t, "ecdsa256")
	cases := []struct {
		name   string
		chunks [][]byte
		want   ErrorCode
	}{
		// Parameter alerts with old record-layer versions (IIS/old OpenSSL answer this way).
		{"alert40 rec ssl3", [][]byte{{0x15, 0x03, 0x00, 0x00, 0x02, 0x02, 40}}, ErrNoCommonParams},
		{"alert40 rec tls10", [][]byte{{0x15, 0x03, 0x01, 0x00, 0x02, 0x02, 40}}, ErrNoCommonParams},
		{"alert70 rec tls10", [][]byte{{0x15, 0x03, 0x01, 0x00, 0x02, 0x02, 70}}, ErrNoCommonParams},
		// The alert split over two TCP segments.
		{"alert71 split", [][]byte{{0x15, 0x03}, {0x03, 0x00, 0x02, 0x02, 71}}, ErrNoCommonParams},
		// A WARNING-level handshake_failure is not a refusal; then close.
		{"warning alert40 then close", [][]byte{{0x15, 0x03, 0x03, 0x00, 0x02, 0x01, 40}}, ErrHandshakeAborted},
		// close_notify first.
		{"close_notify", [][]byte{{0x15, 0x03, 0x03, 0x00, 0x02, 0x01, 0x00}}, ErrHandshakeAborted},
		// Fatal alert 0 (close_notify sent as fatal).
		{"fatal close_notify", [][]byte{{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x00}}, ErrHandshakeAborted},
		// Alert 42 bad_certificate / 116 certificate_required before cert: not parameters.
		{"alert42", [][]byte{{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 42}}, ErrHandshakeAborted},
		{"alert116", [][]byte{{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 116}}, ErrHandshakeAborted},
		// Record header with an oversized length (protocol violation by a TLS-looking peer).
		{"oversized record header", [][]byte{{0x16, 0x03, 0x03, 0xff, 0xff}}, ErrHandshakeAborted},
		// SSLv2 ServerHello (0x80 length prefix): not a TLS record.
		{"sslv2 server hello", [][]byte{{0x80, 0x2e, 0x04, 0x00, 0x01, 0x00, 0x02}}, ErrNotTLS},
		// SMTP / FTP / proxy banners on 443.
		{"smtp banner", [][]byte{[]byte("220 mx.example.com ESMTP\r\n")}, ErrNotTLS},
		{"proxy v2 sig", [][]byte{{0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a}}, ErrNotTLS},
		// One TLS-looking byte, then close: ungraded.
		{"0x16 then close", [][]byte{{0x16}}, ErrHandshakeAborted},
		// A ServerHello choosing a suite we never offered: OUR client aborts locally with a
		// handshake_failure alert. That is not a peer refusal.
		{"server picks unoffered RC4", [][]byte{tls12ServerHello(0x0005, 0x0303, nil)}, ErrHandshakeAborted},
		// SSL 3.0 selected via supported_versions in an otherwise TLS 1.2-looking hello.
		{"ssl3 via supported_versions", [][]byte{tls12ServerHello(0x1301, 0x0303, []byte{0x00, 0x2b, 0x00, 0x02, 0x03, 0x00})}, ErrNoCommonParams},
		// A version ABOVE 1.3 / a draft version: aborted, not legacy.
		{"draft tls13 7f1c via supported_versions", [][]byte{tls12ServerHello(0x1301, 0x0303, []byte{0x00, 0x2b, 0x00, 0x02, 0x7f, 0x1c})}, ErrHandshakeAborted},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			srv := replyServer(t, c.chunks...)
			raw := rawHandshakeErr(t, srv.addrPort().String())
			srv2 := replyServer(t, c.chunks...)
			res, fn := run(t, srv2, ca.pool, nil)
			if res.Error != c.want {
				t.Errorf("got %q want %q (raw error: %v)", res.Error, c.want, raw)
			}
			if srv2.accepted.Load() != 1 || fn.dials.Load() != 1 {
				t.Errorf("one handshake violated")
			}
		})
	}
}

// After a valid ServerHello (parameters AGREED) the server sends handshake_failure before
// its certificate. The classifier says "refused every protocol version, cipher suite and key
// exchange offered" (F). Documented as an observation, not asserted as a defect.
func TestR3_AlertAfterServerHelloBeforeCert(t *testing.T) {
	ca := newCA(t, "ecdsa256")
	srv := replyServer(t, tls12ServerHello(0xc02b, 0x0303, nil), []byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 40})
	res, _ := run(t, srv, ca.pool, nil)
	t.Logf("ServerHello(ECDHE-ECDSA-AES128-GCM agreed) + alert 40 -> %q", res.Error)
}

// --- Mutation-style probes on the order of rules ----------------------------------------------

// Rule 2 (timeout) must not mask rule 5: valid TLS bytes then a stall is a timeout (ungraded),
// non-TLS bytes then a stall is not_tls? The plan's order puts timeout first, so a slow HTTP
// server is ungraded. This documents it.
func TestR3_NonTLSThenStallOrder(t *testing.T) {
	ca := newCA(t, "ecdsa256")
	srv := startRaw(t, func(c net.Conn) {
		_, _ = c.Read(make([]byte, 8192))
		_, _ = c.Write([]byte("HTTP/1.1 ")) // fewer than 5 bytes of a "record": crypto/tls waits for more
		time.Sleep(3 * time.Second)
	})
	res, _ := run(t, srv, ca.pool, func(o *Options) { o.HandshakeTimeout = 500 * time.Millisecond })
	t.Logf("partial non-TLS bytes then stall -> %q (rule 2 precedes rule 5)", res.Error)
	if res.Error != ErrTimeout && res.Error != ErrNotTLS {
		t.Errorf("unexpected %q", res.Error)
	}
}
