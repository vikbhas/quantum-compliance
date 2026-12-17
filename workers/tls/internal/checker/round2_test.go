package checker

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"quantumready/workers/tls/internal/trust"
)

// Round-2 regression tests. Each test name carries the review finding ID it covers.

// --- Fix 1: explicit trust anchors, never the platform verifier ---------------------------

func TestDA1_RootsAreMandatory(t *testing.T) {
	ca := newCA(t, "ecdsa256")
	srv := startTLS(t, baseServerConfig(ca.issue(t, certSpec{})))
	for name, roots := range map[string]*trust.Anchors{"nil": nil, "zero": {}} {
		fn := &fakeNet{ap: srv.addrPort()}
		res := Check(context.Background(), host, Options{Network: fn, Roots: roots})
		if res.Error != ErrInternal || res.Observation != nil {
			t.Fatalf("%s roots: %+v", name, res)
		}
		if fn.resolves.Load() != 0 || fn.dials.Load() != 0 {
			t.Fatalf("%s roots: resolved/dialed without trust anchors", name)
		}
	}
}

// A leaf whose issuer is NOT sent by the server, with AIA (caIssuers) and OCSP URLs pointing
// at a loopback listener. Go's pure verifier with an explicit pool never fetches; the
// platform verifier (nil/system roots on darwin/Windows) would GET the AIA URL.
func TestDA1_NoAIAOrOCSPFetchDuringVerify(t *testing.T) {
	var hits atomic.Int32
	aia := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusNotFound)
	}))
	defer aia.Close()

	root := newCA(t, "ecdsa256")
	interKey := newKey(t, "ecdsa256")
	interTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial.Add(1)), Subject: pkix.Name{CommonName: "QuantumReady Test Intermediate"},
		NotBefore: testNow.Add(-24 * time.Hour), NotAfter: testNow.Add(365 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	interDER, err := x509.CreateCertificate(rand.Reader, interTmpl, root.cert, interKey.Public(), root.key)
	if err != nil {
		t.Fatal(err)
	}
	inter, err := x509.ParseCertificate(interDER)
	if err != nil {
		t.Fatal(err)
	}
	leafKey := newKey(t, "ecdsa256")
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial.Add(1)), Subject: pkix.Name{CommonName: host}, DNSNames: []string{host},
		NotBefore: testNow.Add(-24 * time.Hour), NotAfter: testNow.Add(30 * 24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IssuingCertificateURL: []string{aia.URL + "/inter.cer"},
		OCSPServer:            []string{aia.URL + "/ocsp"},
		CRLDistributionPoints: []string{aia.URL + "/crl"},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, inter, leafKey.Public(), interKey)
	if err != nil {
		t.Fatal(err)
	}
	srv := startTLS(t, baseServerConfig(tls.Certificate{Certificate: [][]byte{leafDER}, PrivateKey: leafKey}))
	res, _ := run(t, srv, root.pool, nil)
	if res.Observation == nil {
		t.Fatalf("error %q", res.Error)
	}
	if res.Observation.Cert.ChainValid {
		t.Fatal("chain with a missing intermediate reported valid")
	}
	if !res.Observation.Cert.HostnameMatch {
		t.Fatal("hostname should match")
	}
	time.Sleep(100 * time.Millisecond) // let any stray asynchronous fetch land
	if n := hits.Load(); n != 0 {
		t.Fatalf("verification made %d HTTP request(s) to the AIA/OCSP/CRL listener", n)
	}
}

// --- Fix 2a: wider ClientHello, minus RC4 -------------------------------------------------

func TestTE1_ClientCipherSuitesExcludeRC4AndIncludeLegacy(t *testing.T) {
	names := map[string]bool{}
	for _, id := range clientCipherSuites {
		n := cipherSuiteName(id)
		if strings.Contains(n, "RC4") {
			t.Fatalf("RC4 suite offered: %s", n)
		}
		names[n] = true
	}
	for _, want := range []string{
		"TLS_RSA_WITH_AES_128_GCM_SHA256", "TLS_RSA_WITH_AES_128_CBC_SHA", "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
		"TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA", "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", "TLS_AES_128_GCM_SHA256",
	} {
		if !names[want] {
			t.Errorf("%s not offered", want)
		}
	}
}

// Go orders insecure suites last in the ClientHello, so a server that honours the client's
// order negotiates ECDHE-AEAD even when it also enables RSA key transport.
func TestTE1_ClientHelloOrdersSecureSuitesFirst(t *testing.T) {
	ca := newCA(t, "rsa2048")
	var offered []uint16
	cfg := baseServerConfig(ca.issue(t, certSpec{key: "rsa2048"}))
	cfg.MaxVersion = tls.VersionTLS12
	cfg.CipherSuites = []uint16{tls.TLS_RSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256}
	cfg.GetConfigForClient = func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		offered = slices.Clone(h.CipherSuites)
		return nil, nil
	}
	srv := startTLS(t, cfg)
	res, _ := run(t, srv, ca.pool, nil)
	if res.Observation == nil || res.Observation.CipherSuite != "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256" || res.Observation.KexGroup == "none" {
		t.Fatalf("%+v", res)
	}
	firstInsecure, lastSecure := len(offered), -1
	insecure := map[uint16]bool{}
	for _, s := range tls.InsecureCipherSuites() {
		insecure[s.ID] = true
	}
	for i, id := range offered {
		if id>>8 == 0x13 { // TLS 1.3 suites are not configurable and are appended separately
			continue
		}
		if insecure[id] && i < firstInsecure {
			firstInsecure = i
		}
		if !insecure[id] && id != 0x00ff /* SCSV */ {
			lastSecure = i
		}
	}
	if firstInsecure == len(offered) || lastSecure > firstInsecure {
		t.Fatalf("insecure suites not last in ClientHello: %x", offered)
	}
}

func TestTE1_LegacyServersAreObserved(t *testing.T) {
	ca := newCA(t, "rsa2048")
	cases := []struct {
		name               string
		minV, maxV         uint16
		suite              uint16
		wantVersion, wantS string
		wantGroup          string
	}{
		{"rsa-kex-tls12", tls.VersionTLS10, tls.VersionTLS12, tls.TLS_RSA_WITH_AES_128_GCM_SHA256, "1.2", "TLS_RSA_WITH_AES_128_GCM_SHA256", "none"},
		{"tls10-rsa-kex", tls.VersionTLS10, tls.VersionTLS10, tls.TLS_RSA_WITH_AES_128_CBC_SHA, "1.0", "TLS_RSA_WITH_AES_128_CBC_SHA", "none"},
		{"3des-only", tls.VersionTLS10, tls.VersionTLS12, tls.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA, "1.2", "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA", "X25519"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cfg := baseServerConfig(ca.issue(t, certSpec{key: "rsa2048"}))
			cfg.MinVersion, cfg.MaxVersion = c.minV, c.maxV
			cfg.CipherSuites = []uint16{c.suite}
			cfg.CurvePreferences = []tls.CurveID{tls.X25519}
			srv := startTLS(t, cfg)
			res, _ := run(t, srv, ca.pool, nil)
			o := res.Observation
			if o == nil {
				t.Fatalf("error %q", res.Error)
			}
			if o.TLSVersion != c.wantVersion || o.CipherSuite != c.wantS || o.KexGroup != c.wantGroup {
				t.Fatalf("%+v", o)
			}
			if c.wantGroup == "none" && o.KexGroupID != 0 {
				t.Fatalf("kexGroupId %d", o.KexGroupID)
			}
			checkGolden(t, c.name, res)
		})
	}
}

// --- Fix 2b: peer closes after the ClientHello without sending a byte ----------------------

func TestTE3_ClosedAfterHello(t *testing.T) {
	ca := newCA(t, "ecdsa256")
	t.Run("close", func(t *testing.T) {
		srv := startRaw(t, func(c net.Conn) {
			_, _ = c.Read(make([]byte, 4096))
		})
		res, _ := run(t, srv, ca.pool, nil)
		if res.Error != ErrClosedAfterHello {
			t.Fatalf("got %+v", res)
		}
		checkGolden(t, "closed-after-hello", res)
	})
	t.Run("immediate close", func(t *testing.T) {
		srv := startRaw(t, func(net.Conn) {})
		res, _ := run(t, srv, ca.pool, nil)
		if res.Error != ErrClosedAfterHello {
			t.Fatalf("got %+v", res)
		}
	})
	t.Run("reset", func(t *testing.T) {
		srv := startRaw(t, func(c net.Conn) {
			_, _ = c.Read(make([]byte, 4096))
			if tc, ok := c.(*net.TCPConn); ok {
				_ = tc.SetLinger(0)
			}
		})
		res, _ := run(t, srv, ca.pool, nil)
		if res.Error != ErrClosedAfterHello {
			t.Fatalf("got %+v", res)
		}
	})
	// A valid TLS record header followed by a drop is an observed TLS server that aborted,
	// not a non-TLS server: ungraded handshake_aborted (DA-tls-checker-9 / TE-r2-2; this
	// test asserted not_tls in round 2 and pinned the defect).
	t.Run("partial record then close is handshake_aborted", func(t *testing.T) {
		srv := startRaw(t, func(c net.Conn) {
			_, _ = c.Read(make([]byte, 4096))
			_, _ = c.Write([]byte{0x16, 0x03, 0x03, 0x00, 0x40})
		})
		res, _ := run(t, srv, ca.pool, nil)
		if res.Error != ErrHandshakeAborted {
			t.Fatalf("got %+v", res)
		}
	})
}

func TestTE3_CappedConnCountsBytes(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	cc := newCappedConn(c1, 64)
	go func() {
		buf := make([]byte, 3)
		_, _ = c2.Read(buf)
		_, _ = c2.Write([]byte{1, 2})
	}()
	if _, err := cc.Write([]byte{9, 9, 9}); err != nil {
		t.Fatal(err)
	}
	if _, err := cc.Read(make([]byte, 8)); err != nil {
		t.Fatal(err)
	}
	if cc.written.Load() != 3 || cc.bytesRead() != 2 {
		t.Fatalf("written=%d read=%d", cc.written.Load(), cc.bytesRead())
	}
}

// --- Fix 2c: server alert before its certificate -> no_common_params -----------------------

func TestTE1_NoCommonParams(t *testing.T) {
	ca := newCA(t, "ecdsa256")
	t.Run("rc4-only server", func(t *testing.T) {
		rsaCA := newCA(t, "rsa2048")
		cfg := baseServerConfig(rsaCA.issue(t, certSpec{key: "rsa2048"}))
		cfg.MaxVersion = tls.VersionTLS12
		cfg.CipherSuites = []uint16{tls.TLS_RSA_WITH_RC4_128_SHA}
		srv := startTLS(t, cfg)
		res, _ := run(t, srv, rsaCA.pool, nil)
		if res.Error != ErrNoCommonParams {
			t.Fatalf("got %+v", res)
		}
		checkGolden(t, "no-common-params", res)
	})
	t.Run("version", func(t *testing.T) {
		cfg := baseServerConfig(ca.issue(t, certSpec{}))
		cfg.MinVersion = tls.VersionTLS13
		srv := startTLS(t, cfg)
		res, _ := run(t, srv, ca.pool, func(o *Options) { o.maxVersion = tls.VersionTLS12 })
		if res.Error != ErrNoCommonParams {
			t.Fatalf("got %+v", res)
		}
	})
}

// --- Fix 2e: servers that require a client certificate ------------------------------------

func TestTE4_ClientCertRequired(t *testing.T) {
	ca := newCA(t, "ecdsa256")
	t.Run("tls12", func(t *testing.T) {
		cfg := baseServerConfig(ca.issue(t, certSpec{}))
		cfg.MaxVersion = tls.VersionTLS12
		cfg.ClientAuth = tls.RequireAnyClientCert
		srv := startTLS(t, cfg)
		res, _ := run(t, srv, ca.pool, nil)
		if res.Error != ErrClientCertRequired {
			t.Fatalf("got %+v", res)
		}
		checkGolden(t, "client-cert-required-tls12", res)
	})
	// TLS 1.3: the client's handshake completes before the server rejects the empty
	// certificate, so the observation is returned (asymmetry documented in ADR 0002).
	t.Run("tls13", func(t *testing.T) {
		cfg := baseServerConfig(ca.issue(t, certSpec{}))
		cfg.ClientAuth = tls.RequireAnyClientCert
		srv := startTLS(t, cfg)
		res, _ := run(t, srv, ca.pool, nil)
		if res.Observation == nil || res.Observation.TLSVersion != "1.3" {
			t.Fatalf("got %+v", res)
		}
	})
	// A server that only *requests* a certificate and accepts none is observed normally.
	t.Run("tls12 optional", func(t *testing.T) {
		cfg := baseServerConfig(ca.issue(t, certSpec{}))
		cfg.MaxVersion = tls.VersionTLS12
		cfg.ClientAuth = tls.RequestClientCert
		srv := startTLS(t, cfg)
		res, _ := run(t, srv, ca.pool, nil)
		if res.Observation == nil {
			t.Fatalf("got %+v", res)
		}
	})
}

// --- Fix 3: pure ML-KEM-1024 --------------------------------------------------------------

func TestTE2_PureMLKEM1024(t *testing.T) {
	ca := newCA(t, "ecdsa256")
	cfg := baseServerConfig(ca.issue(t, certSpec{}))
	cfg.MinVersion = tls.VersionTLS13
	cfg.CurvePreferences = []tls.CurveID{tls.CurveID(514)}
	srv := startTLS(t, cfg)
	res, _ := run(t, srv, ca.pool, nil)
	o := res.Observation
	if o == nil || o.KexGroup != "MLKEM1024" || o.KexGroupID != 514 || o.X25519MLKEM768 {
		t.Fatalf("%+v", res)
	}
	checkGolden(t, "mlkem1024-only", res)
}

// --- Round 3, fix 2: DA-tls-checker-9 (+TE-r2-1, RED-11, TE-r2-2, TE-r2-3) ----------------
// F only for positively observed facts. Everything a standard client could not finish for
// another reason is the ungraded handshake_aborted.

// alertServer reads the ClientHello and answers with one fatal TLS alert record.
func alertServer(t *testing.T, desc byte) *testServer {
	t.Helper()
	return startRaw(t, func(c net.Conn) {
		_, _ = c.Read(make([]byte, 8192))
		_, _ = c.Write([]byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, desc})
	})
}

// dropConn runs a real crypto/tls server but closes the TCP connection as soon as the server
// tries to read again after writing its first flight (a mid-handshake drop).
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

// truncConn forwards only the first `left` bytes the server writes, then closes.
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

// alertAfterFlightConn: a real TLS 1.2 server sends its whole flight (certificate included);
// on its next read it sends a fatal handshake_failure alert instead and closes.
type alertAfterFlightConn struct {
	net.Conn
	wrote atomic.Bool
}

func (a *alertAfterFlightConn) Write(p []byte) (int, error) {
	a.wrote.Store(true)
	return a.Conn.Write(p)
}
func (a *alertAfterFlightConn) Read(p []byte) (int, error) {
	if a.wrote.Load() {
		_, _ = a.Conn.Write([]byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 40})
		_ = a.Conn.Close()
		return 0, net.ErrClosed
	}
	return a.Conn.Read(p)
}

func assertOneConnection(t *testing.T, srv *testServer, fn *fakeNet) {
	t.Helper()
	if srv.accepted.Load() != 1 || fn.dials.Load() != 1 || fn.resolves.Load() != 1 {
		t.Fatalf("one handshake per check violated: accepted=%d dials=%d resolves=%d", srv.accepted.Load(), fn.dials.Load(), fn.resolves.Load())
	}
}

func TestDA9_ParameterAlertsAreNoCommonParams(t *testing.T) {
	ca := newCA(t, "ecdsa256")
	for name, d := range map[string]byte{"handshake_failure": 40, "protocol_version": 70, "insufficient_security": 71} {
		t.Run(name, func(t *testing.T) {
			srv := alertServer(t, d)
			res, fn := run(t, srv, ca.pool, nil)
			if res.Error != ErrNoCommonParams {
				t.Fatalf("alert %d: got %+v", d, res)
			}
			assertOneConnection(t, srv, fn)
			checkGolden(t, "alert-"+name, res)
		})
	}
}

func TestDA9_OtherAlertsAreHandshakeAborted(t *testing.T) {
	ca := newCA(t, "ecdsa256")
	for name, d := range map[string]byte{
		"record_overflow": 22, "illegal_parameter": 47, "access_denied": 49, "decode_error": 50,
		"internal_error": 80, "user_canceled": 90, "unrecognized_name": 112,
	} {
		t.Run(name, func(t *testing.T) {
			srv := alertServer(t, d)
			res, fn := run(t, srv, ca.pool, nil)
			if res.Error != ErrHandshakeAborted {
				t.Fatalf("alert %d: got %+v", d, res)
			}
			assertOneConnection(t, srv, fn)
			if name == "decode_error" {
				checkGolden(t, "handshake-aborted-alert", res)
			}
		})
	}
}

// TE-tls-checker-r2-3: an alert after the certificate was seen is not "no common
// parameters". Kills the mutant that drops `!f.certSeen` from classifyHandshake.
func TestTE_r2_3_AlertAfterCertificateIsHandshakeAborted(t *testing.T) {
	ca := newCA(t, "ecdsa256")
	cfg := baseServerConfig(ca.issue(t, certSpec{}))
	cfg.MaxVersion = tls.VersionTLS12
	srv := startRaw(t, func(c net.Conn) {
		_ = tls.Server(&alertAfterFlightConn{Conn: c}, cfg).Handshake()
	})
	res, fn := run(t, srv, ca.pool, nil)
	if res.Error != ErrHandshakeAborted {
		t.Fatalf("got %+v", res)
	}
	assertOneConnection(t, srv, fn)
	checkGolden(t, "alert-after-certificate", res)
}

// TE-tls-checker-r2-2: valid TLS bytes followed by a drop are not "not TLS".
func TestTE_r2_2_MidHandshakeDropIsHandshakeAborted(t *testing.T) {
	ca := newCA(t, "ecdsa256")
	t.Run("tls12 drop after server flight", func(t *testing.T) {
		cfg := baseServerConfig(ca.issue(t, certSpec{}))
		cfg.MaxVersion = tls.VersionTLS12
		srv := startRaw(t, func(c net.Conn) {
			_ = tls.Server(&dropConn{Conn: c}, cfg).Handshake()
		})
		res, fn := run(t, srv, ca.pool, nil)
		if res.Error != ErrHandshakeAborted {
			t.Fatalf("got %+v", res)
		}
		assertOneConnection(t, srv, fn)
		checkGolden(t, "handshake-aborted-drop", res)
	})
	t.Run("truncated ServerHello", func(t *testing.T) {
		cfg := baseServerConfig(ca.issue(t, certSpec{}))
		srv := startRaw(t, func(c net.Conn) {
			_ = tls.Server(&truncConn{Conn: c, left: 60}, cfg).Handshake()
		})
		res, _ := run(t, srv, ca.pool, nil)
		if res.Error != ErrHandshakeAborted {
			t.Fatalf("got %+v", res)
		}
	})
}

// Control: a server that answers with non-TLS bytes is still not_tls (F).
func TestDA9_NonTLSBytesStayNotTLS(t *testing.T) {
	ca := newCA(t, "ecdsa256")
	for name, reply := range map[string][]byte{
		"http":             []byte("HTTP/1.1 400 Bad Request\r\n\r\n"),
		"ssh banner":       []byte("SSH-2.0-OpenSSH_9.9\r\n"),
		"bad content type": {0x18, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28},
		"bad major":        {0x16, 0x02, 0x03, 0x00, 0x02, 0x02, 0x28},
		"one non-TLS byte": {0x00},
	} {
		t.Run(name, func(t *testing.T) {
			srv := startRaw(t, func(c net.Conn) {
				_, _ = c.Read(make([]byte, 8192))
				_, _ = c.Write(reply)
			})
			res, _ := run(t, srv, ca.pool, nil)
			if res.Error != ErrNotTLS {
				t.Fatalf("got %+v", res)
			}
		})
	}
}

// A server that selects SSL 3.0 (below our TLS 1.0 floor) is an observed legacy server:
// no_common_params (F). Our client aborts locally with "server selected unsupported
// protocol version 300".
func TestDA9_SSL3ServerHelloIsNoCommonParams(t *testing.T) {
	ca := newCA(t, "ecdsa256")
	body := []byte{0x03, 0x00}                  // server_version SSL 3.0
	body = append(body, make([]byte, 32)...)    // random
	body = append(body, 0x00, 0x00, 0x2f, 0x00) // empty session id, TLS_RSA_WITH_AES_128_CBC_SHA, null compression
	hs := append([]byte{0x02, 0x00, 0x00, byte(len(body))}, body...)
	rec := append([]byte{0x16, 0x03, 0x00, 0x00, byte(len(hs))}, hs...)
	srv := startRaw(t, func(c net.Conn) {
		_, _ = c.Read(make([]byte, 8192))
		_, _ = c.Write(rec)
		_, _ = c.Read(make([]byte, 64))
	})
	res, fn := run(t, srv, ca.pool, nil)
	if res.Error != ErrNoCommonParams {
		t.Fatalf("got %+v", res)
	}
	assertOneConnection(t, srv, fn)
	checkGolden(t, "ssl3-server-hello", res)
}

// A working TLS server whose leaf has a negative serial: Go's x509 parser refuses it, so a
// standard client cannot process the certificate. That is not "not TLS" (DA-9, DA PoC).
func TestDA9_NegativeSerialLeafIsHandshakeAborted(t *testing.T) {
	ca := newCA(t, "ecdsa256")
	key := newKey(t, "ecdsa256")
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(0x7f), Subject: pkix.Name{CommonName: host}, DNSNames: []string{host},
		NotBefore: testNow.Add(-24 * time.Hour), NotAfter: testNow.Add(30 * 24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, key.Public(), ca.key)
	if err != nil {
		t.Fatal(err)
	}
	// TBSCertificate starts with [0] version v3 (a0 03 02 01 02) then serial INTEGER 0x7f.
	// Flip the serial to 0x81 (-127): same length, so the DER structure stays well formed.
	marker := []byte{0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x01, 0x7f}
	i := bytes.Index(der, marker)
	if i < 0 {
		t.Fatal("serial marker not found")
	}
	der[i+len(marker)-1] = 0x81
	if _, err := x509.ParseCertificate(der); err == nil || !strings.Contains(err.Error(), "negative serial") {
		t.Fatalf("test leaf should be refused for its negative serial, got %v", err)
	}
	cfg := baseServerConfig(tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key})
	srv := startTLS(t, cfg)
	res, fn := run(t, srv, ca.pool, nil)
	if res.Error != ErrHandshakeAborted {
		t.Fatalf("got %+v", res)
	}
	assertOneConnection(t, srv, fn)
	checkGolden(t, "negative-serial-leaf", res)
}

// The alert description is read from the *net.OpError crypto/tls returns for a peer alert.
// Its Err is the unexported alert type, NOT tls.AlertError, on go1.27.5 (judge verified).
func TestDA9_PeerAlertDescription(t *testing.T) {
	for _, c := range []struct {
		name string
		err  error
		want uint8
		ok   bool
	}{
		{"remote AlertError", &net.OpError{Op: "remote error", Err: tls.AlertError(70)}, 70, true},
		{"wrapped remote", fmt.Errorf("x: %w", &net.OpError{Op: "remote error", Err: tls.AlertError(71)}), 71, true},
		{"local error", &net.OpError{Op: "local error", Err: tls.AlertError(40)}, 0, false},
		{"bare AlertError", tls.AlertError(40), 0, false},
		{"remote non-alert", &net.OpError{Op: "remote error", Err: errors.New("x")}, 0, false},
		{"remote nil", &net.OpError{Op: "remote error"}, 0, false},
		{"other", context.Canceled, 0, false},
	} {
		got, ok := peerAlert(c.err)
		if got != c.want || ok != c.ok {
			t.Errorf("%s: got (%d,%v) want (%d,%v)", c.name, got, ok, c.want, c.ok)
		}
	}
}

// The real unexported alert type from crypto/tls is recognised: drive it through a client.
func TestDA9_PeerAlertDescriptionFromRealCryptoTLS(t *testing.T) {
	srv := alertServer(t, 71)
	c, err := net.Dial("tcp", srv.addrPort().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	err = tls.Client(c, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}).Handshake()
	var ae tls.AlertError
	if errors.As(err, &ae) {
		t.Logf("note: this Go version exposes peer alerts as tls.AlertError")
	}
	if d, ok := peerAlert(err); !ok || d != 71 {
		t.Fatalf("peerAlert(%v) = %d, %v", err, d, ok)
	}
}

func TestDA9_ServerVersionBelowTLS10(t *testing.T) {
	for msg, want := range map[string]bool{
		"tls: server selected unsupported protocol version 300":  true,
		"tls: server selected unsupported protocol version 2":    true,
		"tls: server selected unsupported protocol version 304":  false,
		"tls: server selected unsupported protocol version 7f1c": false,
		"tls: server selected unsupported protocol version zz":   false,
		"tls: something else": false,
	} {
		if got := serverVersionBelowTLS10(errors.New(msg)); got != want {
			t.Errorf("%q: got %v", msg, got)
		}
	}
	if serverVersionBelowTLS10(nil) {
		t.Error("nil error")
	}
}

func TestDA9_CappedConnRecordsFirstBytes(t *testing.T) {
	for _, c := range []struct {
		name  string
		chunk [][]byte
		want  bool
	}{
		{"handshake", [][]byte{{0x16, 0x03, 0x01, 0x00}}, true},
		{"alert split over reads", [][]byte{{0x15}, {0x03}, {0x03}}, true},
		{"ccs", [][]byte{{0x14, 0x03, 0x03}}, true},
		{"appdata", [][]byte{{0x17, 0x03, 0x03}}, true},
		{"partial ok prefix", [][]byte{{0x16}}, true},
		{"nothing", nil, true},
		{"http", [][]byte{[]byte("HTTP")}, false},
		{"type 0x13", [][]byte{{0x13, 0x03, 0x03}}, false},
		{"type 0x18", [][]byte{{0x18, 0x03, 0x03}}, false},
		{"major 2", [][]byte{{0x16, 0x02}}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			c1, c2 := net.Pipe()
			defer c1.Close()
			cc := newCappedConn(c1, 64)
			go func() {
				for _, b := range c.chunk {
					_, _ = c2.Write(b)
				}
				_ = c2.Close()
			}()
			buf := make([]byte, 1)
			for {
				if _, err := cc.Read(buf); err != nil {
					break
				}
			}
			if got := cc.looksLikeTLSRecord(); got != c.want {
				t.Fatalf("got %v", got)
			}
		})
	}
}

// Rule 1 (cert-chain bomb) also covers crypto/tls refusing an oversized handshake message by
// its length header, which happens before our equal 256 KiB read cap is reached. The server
// positively sent it, so it stays not_tls (F) and cannot be laundered into handshake_aborted
// by padding the chain (round 3 plan change request PCR-3).
func TestDA9_OversizedHandshakeMessage(t *testing.T) {
	for msg, want := range map[string]bool{
		"tls: handshake message of length 358400 bytes exceeds maximum of 262144 bytes": true,
		// PCR-16 ratified only in narrowed form (round 3 verdict, TE-tls-checker-r3-2).
		"tls: handshake message of length 70000 bytes exceeds maximum of 65536 bytes": false,
		"tls: handshake message of length 10 bytes":                                   false,
		"tls: failed to parse certificate from server: x509: negative serial number":  false,
	} {
		if got := isOversizedHandshakeMessage(errors.New(msg)); got != want {
			t.Errorf("%q: got %v", msg, got)
		}
	}
	if isOversizedHandshakeMessage(nil) {
		t.Error("nil")
	}
}
