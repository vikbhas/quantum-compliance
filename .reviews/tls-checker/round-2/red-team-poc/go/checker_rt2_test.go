package checker

// Red-team PoC, tls-checker round 2. NOT part of the application test suite.
// Compiled into package checker via `go test -overlay` (see run-go-poc.sh); no application
// file is modified. Uses the package's own loopback helpers (startRaw, startTLS, fakeNet, run).
//
// Convention: each test asserts the SECURE / HONEST behaviour. A FAILING test = the attack worked.
// All traffic is loopback only.

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"quantumready/workers/tls/internal/trust"
)

// RT2-C1 (port of round-1 RT-10 to the round-2 API): a trickling target is bounded by the
// handshake deadline.
func TestRT2_TrickleServerBoundedByHandshakeDeadline(t *testing.T) {
	srv := startRaw(t, func(c net.Conn) {
		_, _ = c.Write([]byte{0x16, 0x03, 0x03, 0x40, 0x00})
		for i := 0; i < 40; i++ {
			if _, err := c.Write([]byte{0x02}); err != nil {
				return
			}
			time.Sleep(300 * time.Millisecond)
		}
	})
	start := time.Now()
	res := Check(context.Background(), "slow.poc-attacker.eu", Options{Network: &fakeNet{ap: srv.addrPort()}, Roots: testAnchors(t)})
	took := time.Since(start)
	t.Logf("trickle target released after %s, result %q", took.Round(time.Millisecond), res.Error)
	if took > DefaultHandshakeTimeout+time.Second {
		t.Errorf("ATTACK WORKED: trickle held the worker for %s", took)
	}
	if res.Error != ErrTimeout {
		t.Errorf("want timeout, got %+v", res)
	}
}

// RT2-C2 (port of RT-11): chain bomb under the read cap, verified against the PRODUCTION
// anchors (116 embedded Mozilla roots), so path building runs against the real pool.
func TestRT2_ChainBombAgainstBundledRoots(t *testing.T) {
	bundled, err := trust.Bundled()
	if err != nil {
		t.Fatal(err)
	}
	ca := newCA(t, "ecdsa256")
	leaf := ca.issue(t, certSpec{dnsNames: []string{host}})
	chain := [][]byte{leaf.Certificate[0]}
	for total := len(leaf.Certificate[0]); total < 230<<10; total += len(ca.cert.Raw) {
		chain = append(chain, ca.cert.Raw)
	}
	leaf.Certificate = chain
	srv := startTLS(t, &tls.Config{Certificates: []tls.Certificate{leaf}, MinVersion: tls.VersionTLS12})
	start := time.Now()
	res, _ := run(t, srv, bundled, nil)
	took := time.Since(start)
	t.Logf("chain of %d certs vs %d bundled roots: %s, error=%q", len(chain), bundled.Len(), took.Round(time.Millisecond), res.Error)
	if took > 3*time.Second {
		t.Errorf("ATTACK WORKED: %d-cert chain cost %s", len(chain), took)
	}
}

// RT2-C3: certificate-driven fetches (AIA caIssuers, OCSP, CRL) on THIS macOS host, using the
// anchors production actually uses: the embedded bundle, and an operator override bundle
// (TLS_WORKER_CA_BUNDLE / -ca-bundle) pointing at the OS file /etc/ssl/cert.pem. The leaf and a
// sent intermediate both name a loopback listener; the intermediate's issuer is not in the pool,
// so a fetching verifier would try to complete the chain.
func TestRT2_NoCertificateDrivenFetchWithProductionAnchors(t *testing.T) {
	var hits atomic.Int32
	lis := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		t.Logf("FETCH: %s %s", r.Method, r.URL.Path)
		w.WriteHeader(http.StatusNotFound)
	}))
	defer lis.Close()

	anchors := map[string]*trust.Anchors{}
	if a, err := trust.Bundled(); err == nil {
		anchors["embedded"] = a
	} else {
		t.Fatal(err)
	}
	if _, err := os.Stat("/etc/ssl/cert.pem"); err == nil {
		a, err := trust.LoadFile("/etc/ssl/cert.pem")
		if err != nil {
			t.Logf("operator bundle /etc/ssl/cert.pem refused by strict parser: %v", err)
		} else {
			anchors["operator:/etc/ssl/cert.pem"] = a
		}
	}

	root := newCA(t, "ecdsa256") // NOT in any pool above
	interKey := newKey(t, "ecdsa256")
	interTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial.Add(1)), Subject: pkix.Name{CommonName: "RT2 Intermediate"},
		NotBefore: testNow.Add(-24 * time.Hour), NotAfter: testNow.Add(365 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
		IssuingCertificateURL: []string{lis.URL + "/root.cer"},
		OCSPServer:            []string{lis.URL + "/ocsp-inter"},
		CRLDistributionPoints: []string{lis.URL + "/inter.crl"},
	}
	interDER, err := x509.CreateCertificate(rand.Reader, interTmpl, root.cert, interKey.Public(), root.key)
	if err != nil {
		t.Fatal(err)
	}
	inter, _ := x509.ParseCertificate(interDER)
	leafKey := newKey(t, "ecdsa256")
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial.Add(1)), Subject: pkix.Name{CommonName: host}, DNSNames: []string{host},
		NotBefore: testNow.Add(-24 * time.Hour), NotAfter: testNow.Add(30 * 24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IssuingCertificateURL: []string{lis.URL + "/inter.cer"},
		OCSPServer:            []string{lis.URL + "/ocsp"},
		CRLDistributionPoints: []string{lis.URL + "/leaf.crl"},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, inter, leafKey.Public(), interKey)
	if err != nil {
		t.Fatal(err)
	}
	for _, withInter := range []bool{false, true} {
		chain := [][]byte{leafDER}
		if withInter {
			chain = append(chain, interDER)
		}
		for name, a := range anchors {
			srv := startTLS(t, baseServerConfig(tls.Certificate{Certificate: chain, PrivateKey: leafKey}))
			res, _ := run(t, srv, a, nil)
			if res.Observation == nil {
				t.Fatalf("%s: %q", name, res.Error)
			}
			if res.Observation.Cert.ChainValid {
				t.Errorf("%s: untrusted chain reported valid", name)
			}
			t.Logf("anchors=%s (%d roots) intermediateSent=%v chainValid=%v", name, a.Len(), withInter, res.Observation.Cert.ChainValid)
		}
	}
	time.Sleep(200 * time.Millisecond)
	if n := hits.Load(); n != 0 {
		t.Errorf("ATTACK WORKED: %d certificate-driven HTTP request(s) reached the loopback listener", n)
	}
}

// RT2-C4: grade laundering via the new UNGRADED outcome client_cert_required. A TLS 1.0,
// RSA-key-transport, 3DES server with a SHA-1 RSA-1024 certificate (an F with five reasons)
// adds "ClientAuth: RequireAnyClientCert". By the time the CertificateRequest arrives the client
// has already observed version, suite and certificate, but Check discards them and returns an
// ungraded code. Honest behaviour: the facts already observed are still graded.
func TestRT2_ClientCertRequestLaundersAnFGrade(t *testing.T) {
	ca := newCA(t, "rsa2048")
	leaf := ca.issue(t, certSpec{key: "rsa1024", sigAlg: x509.SHA1WithRSA})
	base := baseServerConfig(leaf)
	base.MinVersion, base.MaxVersion = tls.VersionTLS10, tls.VersionTLS10
	base.CipherSuites = []uint16{tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA}

	plain := base.Clone()
	srvPlain := startTLS(t, plain)
	resPlain, _ := run(t, srvPlain, ca.pool, nil)
	if resPlain.Observation == nil {
		t.Fatalf("control: legacy server not observed: %+v", resPlain)
	}
	t.Logf("control (no client auth): observed TLS %s %s sig=%s key=%d -> graded",
		resPlain.Observation.TLSVersion, resPlain.Observation.CipherSuite,
		resPlain.Observation.Cert.SignatureAlgorithm, resPlain.Observation.Cert.KeySizeBits)

	mtls := base.Clone()
	mtls.ClientAuth = tls.RequireAnyClientCert
	srv := startTLS(t, mtls)
	res, _ := run(t, srv, ca.pool, nil)
	t.Logf("same server + RequireAnyClientCert -> %+v", res)
	if res.Observation == nil && (res.Error == ErrClientCertRequired) {
		t.Errorf("ATTACK WORKED: an F-grade legacy server became ungraded %q by requesting a client certificate", res.Error)
	}
}

// RT2-C5: grade laundering via closed_after_hello (ungraded, copy suggests a temporary or
// PQ-intolerance problem). A server that is reachable but simply RSTs every ClientHello used to
// be not_tls (F); now it is ungraded with "try again later". Reported as INFO in red-team.md
// (a server can always refuse to complete a handshake); kept here to pin the behaviour.
func TestRT2_ResetAfterHelloIsUngraded(t *testing.T) {
	srv := startRaw(t, func(c net.Conn) {
		_, _ = c.Read(make([]byte, 4096))
		if tc, ok := c.(*net.TCPConn); ok {
			_ = tc.SetLinger(0)
		}
	})
	res, _ := run(t, srv, testAnchors(t), nil)
	t.Logf("RST after ClientHello -> %q (ungraded)", res.Error)
	if res.Error != ErrClosedAfterHello {
		t.Fatalf("unexpected %+v", res)
	}
}

// RT2-C6: every fatal alert before the certificate is labelled no_common_params, which is
// graded F with the text "The server refused every protocol version, cipher suite and key
// exchange offered". Alerts that say nothing about parameters (internal_error, unrecognized_name,
// access_denied, user_canceled) and the alerts a PQ-intolerant parser sends for our ~1.5 KB
// ClientHello (decode_error, illegal_parameter, record_overflow) get the same false claim and an
// F. Honest behaviour: only handshake_failure / protocol_version / insufficient_security map to
// no_common_params; the rest are ungraded (like closed_after_hello).
func TestRT2_NonParameterAlertsMislabelledNoCommonParams(t *testing.T) {
	alerts := map[string]byte{
		"internal_error(80)":    80,
		"unrecognized_name(112)": 112,
		"access_denied(49)":     49,
		"decode_error(50)":      50,
		"illegal_parameter(47)": 47,
		"record_overflow(22)":   22,
		"user_canceled(90)":     90,
	}
	for name, desc := range alerts {
		srv := startRaw(t, func(c net.Conn) {
			_, _ = c.Read(make([]byte, 8192))
			_, _ = c.Write([]byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, desc})
		})
		res, _ := run(t, srv, testAnchors(t), nil)
		t.Logf("server alert %-24s -> %q", name, res.Error)
		if res.Error == ErrNoCommonParams {
			t.Errorf("ATTACK WORKED: alert %s is reported as 'refused every protocol version, cipher suite and key exchange' and graded F", name)
		}
	}
	// Control: handshake_failure(40) is the honest no_common_params case.
	srv := startRaw(t, func(c net.Conn) {
		_, _ = c.Read(make([]byte, 8192))
		_, _ = c.Write([]byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 40})
	})
	if res, _ := run(t, srv, testAnchors(t), nil); res.Error != ErrNoCommonParams {
		t.Errorf("control handshake_failure -> %q", res.Error)
	}
}

// RT2-C7: worker exhaustion through the widened (insecure) client suites. The most expensive
// legacy path a server can force is RSA key transport with a large RSA key over TLS 1.0 3DES-CBC.
// Measures per-handshake wall time; crypto/tls rejects RSA keys > 8192 bits outright.
func TestRT2_WidenedSuitesStayCheap(t *testing.T) {
	k, err := rsa.GenerateKey(rand.Reader, 4096)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial.Add(1)), Subject: pkix.Name{CommonName: host}, DNSNames: []string{host},
		NotBefore: testNow.Add(-time.Hour), NotAfter: testNow.Add(time.Hour),
		KeyUsage: x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	cfg := baseServerConfig(tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k})
	cfg.MinVersion, cfg.MaxVersion = tls.VersionTLS10, tls.VersionTLS10
	cfg.CipherSuites = []uint16{tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA}
	srv := startTLS(t, cfg)
	const n = 20
	start := time.Now()
	for i := 0; i < n; i++ {
		if res, _ := run(t, srv, testAnchors(t), nil); res.Observation == nil {
			t.Fatalf("not observed: %+v", res)
		}
	}
	avg := time.Since(start) / n
	t.Logf("TLS 1.0 RSA-4096 key transport + 3DES: avg %s per check (client + loopback server)", avg)
	if avg > 250*time.Millisecond {
		t.Errorf("ATTACK WORKED: legacy path costs %s per check", avg)
	}
}
