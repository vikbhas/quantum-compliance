package checker

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"quantumready/workers/tls/internal/trust"
)

// Test certificates are generated at test time with the standard library and never
// written to the repository (CLAUDE.md: no keys in fixtures).

var testNow = time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)

type certSpec struct {
	key       string // "ecdsa256" (default), "rsa1024", "rsa2048", "ed25519"
	sigAlg    x509.SignatureAlgorithm
	dnsNames  []string
	notBefore time.Time
	notAfter  time.Time
	selfSign  bool
}

type testCA struct {
	cert *x509.Certificate
	key  crypto.Signer
	pool *trust.Anchors
}

var serial atomic.Int64

func newKey(t testing.TB, kind string) crypto.Signer {
	t.Helper()
	var (
		k   crypto.Signer
		err error
	)
	switch kind {
	// Deliberately weak/legacy keys: these are detection INPUTS for tls.cert.weak-key and
	// tls.cert.quantum-vulnerable-key, generated in memory at test time and never shipped.
	case "rsa1024":
		k, err = rsa.GenerateKey(rand.Reader, 1024) // nosemgrep: go.lang.security.audit.crypto.use_of_weak_rsa_key.use-of-weak-rsa-key
	case "rsa2048":
		k, err = rsa.GenerateKey(rand.Reader, 2048) // nosemgrep: go.lang.security.audit.crypto.use_of_weak_rsa_key.use-of-weak-rsa-key
	case "ed25519":
		_, k, err = ed25519.GenerateKey(rand.Reader)
	default:
		k, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	}
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func newCA(t testing.TB, keyKind string) *testCA {
	t.Helper()
	key := newKey(t, keyKind)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(serial.Add(1)),
		Subject:               pkix.Name{CommonName: "QuantumReady Test CA"},
		NotBefore:             testNow.Add(-365 * 24 * time.Hour),
		NotAfter:              testNow.Add(365 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool, err := trust.FromCerts(cert)
	if err != nil {
		t.Fatal(err)
	}
	return &testCA{cert: cert, key: key, pool: pool}
}

func (ca *testCA) issue(t testing.TB, s certSpec) tls.Certificate {
	t.Helper()
	key := newKey(t, s.key)
	if s.notBefore.IsZero() {
		s.notBefore = testNow.Add(-24 * time.Hour)
	}
	if s.notAfter.IsZero() {
		s.notAfter = testNow.Add(90 * 24 * time.Hour)
	}
	if s.dnsNames == nil {
		s.dnsNames = []string{"pq.example.com"}
	}
	tmpl := &x509.Certificate{
		SerialNumber:       big.NewInt(serial.Add(1)),
		Subject:            pkix.Name{CommonName: s.dnsNames[0]},
		DNSNames:           s.dnsNames,
		NotBefore:          s.notBefore,
		NotAfter:           s.notAfter,
		KeyUsage:           x509.KeyUsageDigitalSignature,
		ExtKeyUsage:        []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		SignatureAlgorithm: s.sigAlg,
	}
	parent, signer := ca.cert, ca.key
	if s.selfSign {
		parent, signer = tmpl, key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, key.Public(), signer)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// testServer is a loopback TLS (or raw) server that counts accepted connections and
// the application bytes the client sent after the handshake.
type testServer struct {
	ln        net.Listener
	accepted  atomic.Int32
	appBytes  atomic.Int64
	handshook atomic.Int32
	wg        sync.WaitGroup
}

func (s *testServer) addrPort() netip.AddrPort {
	return netip.MustParseAddrPort(s.ln.Addr().String())
}

func startRaw(t testing.TB, handle func(net.Conn)) *testServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &testServer{ln: ln}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			s.accepted.Add(1)
			s.wg.Add(1)
			go func() {
				defer s.wg.Done()
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(10 * time.Second))
				handle(c)
			}()
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		s.wg.Wait()
	})
	return s
}

func startTLS(t testing.TB, cfg *tls.Config) *testServer {
	t.Helper()
	var s *testServer
	s = startRaw(t, func(c net.Conn) {
		tc := tls.Server(c, cfg)
		if err := tc.Handshake(); err != nil {
			return
		}
		s.handshook.Add(1)
		n, _ := io.Copy(io.Discard, tc)
		s.appBytes.Add(n)
	})
	return s
}

// fakeNet resolves every host to one loopback test server and dials it directly.
type fakeNet struct {
	ap         netip.AddrPort
	resolveErr error
	dialErr    error
	resolves   atomic.Int32
	dials      atomic.Int32
}

func (f *fakeNet) Resolve(context.Context, string) (netip.AddrPort, error) {
	f.resolves.Add(1)
	if f.resolveErr != nil {
		return netip.AddrPort{}, f.resolveErr
	}
	return f.ap, nil
}

func (f *fakeNet) Dial(ctx context.Context, ap netip.AddrPort) (net.Conn, error) {
	f.dials.Add(1)
	if f.dialErr != nil {
		return nil, f.dialErr
	}
	var d net.Dialer
	return d.DialContext(ctx, "tcp", ap.String())
}

// testAnchors is a throwaway one-root trust store for tests that never reach verification.
func testAnchors(t testing.TB) *trust.Anchors {
	t.Helper()
	return newCA(t, "ecdsa256").pool
}
