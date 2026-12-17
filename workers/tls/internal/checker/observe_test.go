package checker

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"quantumready/workers/tls/internal/netguard"
	"quantumready/workers/tls/internal/trust"
)

var update = flag.Bool("update", false, "rewrite testdata/golden/*.json")

const host = "pq.example.com"

func baseServerConfig(cert tls.Certificate) *tls.Config {
	return &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS10}
}

func run(t *testing.T, srv *testServer, roots *trust.Anchors, mod func(*Options)) (Result, *fakeNet) {
	t.Helper()
	fn := &fakeNet{ap: srv.addrPort()}
	opts := Options{Network: fn, Roots: roots, Now: func() time.Time { return testNow }}
	if mod != nil {
		mod(&opts)
	}
	return Check(context.Background(), host, opts), fn
}

var dateRe = regexp.MustCompile(`"not(Before|After)": "[^"]+"`)

func checkGolden(t *testing.T, name string, res Result) {
	t.Helper()
	got, err := json.MarshalIndent(res, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	got = dateRe.ReplaceAll(got, []byte(`"not$1": "NORMALISED"`))
	got = append(got, '\n')
	path := filepath.Join("testdata", "golden", name+".json")
	if *update {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("missing golden %s (run go test -update): %v", path, err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("%s mismatch\n got: %s\nwant: %s", name, got, want)
	}
}

func TestHandshakeCases(t *testing.T) {
	ca := newCA(t, "ecdsa256")
	rsaCA := newCA(t, "rsa2048")
	cases := []struct {
		name   string
		cfg    func() *tls.Config
		roots  *trust.Anchors
		expect func(*testing.T, *Observation)
	}{
		{"x25519mlkem768-only", func() *tls.Config {
			c := baseServerConfig(ca.issue(t, certSpec{}))
			c.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
			return c
		}, ca.pool, func(t *testing.T, o *Observation) {
			if o.KexGroup != "X25519MLKEM768" || o.KexGroupID != 4588 || !o.X25519MLKEM768 || o.TLSVersion != "1.3" {
				t.Fatalf("%+v", o)
			}
		}},
		{"secp256r1mlkem768-only", func() *tls.Config {
			c := baseServerConfig(ca.issue(t, certSpec{}))
			c.CurvePreferences = []tls.CurveID{tls.SecP256r1MLKEM768}
			return c
		}, ca.pool, func(t *testing.T, o *Observation) {
			if o.KexGroup != "SecP256r1MLKEM768" || o.X25519MLKEM768 {
				t.Fatalf("%+v", o)
			}
		}},
		{"secp384r1mlkem1024-only", func() *tls.Config {
			c := baseServerConfig(ca.issue(t, certSpec{}))
			c.CurvePreferences = []tls.CurveID{tls.SecP384r1MLKEM1024}
			return c
		}, ca.pool, func(t *testing.T, o *Observation) {
			if o.KexGroup != "SecP384r1MLKEM1024" || o.X25519MLKEM768 {
				t.Fatalf("%+v", o)
			}
		}},
		{"x25519-only", func() *tls.Config {
			c := baseServerConfig(ca.issue(t, certSpec{}))
			c.CurvePreferences = []tls.CurveID{tls.X25519}
			return c
		}, ca.pool, func(t *testing.T, o *Observation) {
			if o.KexGroup != "X25519" || o.X25519MLKEM768 {
				t.Fatalf("%+v", o)
			}
		}},
		{"p256-hrr", func() *tls.Config {
			c := baseServerConfig(ca.issue(t, certSpec{}))
			c.CurvePreferences = []tls.CurveID{tls.CurveP256}
			return c
		}, ca.pool, func(t *testing.T, o *Observation) {
			if o.KexGroup != "P-256" {
				t.Fatalf("%+v", o)
			}
		}},
		{"tls12-aead", func() *tls.Config {
			c := baseServerConfig(ca.issue(t, certSpec{}))
			c.MaxVersion = tls.VersionTLS12
			c.CurvePreferences = []tls.CurveID{tls.X25519}
			c.CipherSuites = []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256}
			return c
		}, ca.pool, func(t *testing.T, o *Observation) {
			if o.TLSVersion != "1.2" || o.CipherSuite != "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256" || o.KexGroup != "X25519" {
				t.Fatalf("%+v", o)
			}
		}},
		{"tls12-cbc", func() *tls.Config {
			c := baseServerConfig(ca.issue(t, certSpec{}))
			c.MaxVersion = tls.VersionTLS12
			c.CurvePreferences = []tls.CurveID{tls.CurveP384}
			c.CipherSuites = []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA}
			return c
		}, ca.pool, func(t *testing.T, o *Observation) {
			if o.CipherSuite != "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA" || o.KexGroup != "P-384" {
				t.Fatalf("%+v", o)
			}
		}},
		{"tls10", func() *tls.Config {
			c := baseServerConfig(ca.issue(t, certSpec{}))
			c.MinVersion, c.MaxVersion = tls.VersionTLS10, tls.VersionTLS10
			c.CurvePreferences = []tls.CurveID{tls.X25519}
			c.CipherSuites = []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA}
			return c
		}, ca.pool, func(t *testing.T, o *Observation) {
			if o.TLSVersion != "1.0" {
				t.Fatalf("%+v", o)
			}
		}},
		{"expired-cert", func() *tls.Config {
			return baseServerConfig(ca.issue(t, certSpec{notBefore: testNow.Add(-60 * 24 * time.Hour), notAfter: testNow.Add(-24 * time.Hour)}))
		}, ca.pool, func(t *testing.T, o *Observation) {
			if o.Cert.ChainValid || !o.Cert.HostnameMatch {
				t.Fatalf("%+v", o.Cert)
			}
		}},
		{"wrong-hostname", func() *tls.Config {
			return baseServerConfig(ca.issue(t, certSpec{dnsNames: []string{"other.example.com"}}))
		}, ca.pool, func(t *testing.T, o *Observation) {
			if !o.Cert.ChainValid || o.Cert.HostnameMatch {
				t.Fatalf("%+v", o.Cert)
			}
		}},
		{"self-signed", func() *tls.Config {
			return baseServerConfig(ca.issue(t, certSpec{selfSign: true}))
		}, ca.pool, func(t *testing.T, o *Observation) {
			if o.Cert.ChainValid || !o.Cert.HostnameMatch {
				t.Fatalf("%+v", o.Cert)
			}
		}},
		{"rsa-1024", func() *tls.Config {
			return baseServerConfig(rsaCA.issue(t, certSpec{key: "rsa1024"}))
		}, rsaCA.pool, func(t *testing.T, o *Observation) {
			if o.Cert.PublicKeyAlgorithm != "RSA" || o.Cert.KeySizeBits != 1024 || o.Cert.SignatureAlgorithm != "SHA256-RSA" {
				t.Fatalf("%+v", o.Cert)
			}
		}},
		{"sha1-signature", func() *tls.Config {
			return baseServerConfig(rsaCA.issue(t, certSpec{key: "rsa2048", sigAlg: x509.SHA1WithRSA}))
		}, rsaCA.pool, func(t *testing.T, o *Observation) {
			if o.Cert.SignatureAlgorithm != "SHA1-RSA" || o.Cert.KeySizeBits != 2048 || o.Cert.ChainValid {
				t.Fatalf("%+v", o.Cert)
			}
		}},
		{"ed25519-cert", func() *tls.Config {
			return baseServerConfig(ca.issue(t, certSpec{key: "ed25519"}))
		}, ca.pool, func(t *testing.T, o *Observation) {
			if o.Cert.PublicKeyAlgorithm != "Ed25519" || o.Cert.KeySizeBits != 256 {
				t.Fatalf("%+v", o.Cert)
			}
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			srv := startTLS(t, c.cfg())
			res, fn := run(t, srv, c.roots, nil)
			if res.Error != "" || res.Observation == nil {
				t.Fatalf("unexpected error %q", res.Error)
			}
			c.expect(t, res.Observation)
			if res.Observation.ResolvedFamily != "ipv4" {
				t.Fatalf("family %q", res.Observation.ResolvedFamily)
			}
			checkGolden(t, c.name, res)
			_ = srv.ln.Close()
			srv.wg.Wait()
			if n := srv.accepted.Load(); n != 1 {
				t.Fatalf("accepted %d connections, want exactly 1 handshake", n)
			}
			if n := srv.appBytes.Load(); n != 0 {
				t.Fatalf("client sent %d application bytes after the handshake", n)
			}
			if fn.resolves.Load() != 1 || fn.dials.Load() != 1 {
				t.Fatalf("resolves=%d dials=%d", fn.resolves.Load(), fn.dials.Load())
			}
		})
	}
}

func TestErrorCases(t *testing.T) {
	ca := newCA(t, "ecdsa256")
	t.Run("slowloris", func(t *testing.T) {
		srv := startRaw(t, func(c net.Conn) { _, _ = io.Copy(io.Discard, c) })
		start := time.Now()
		res, _ := run(t, srv, ca.pool, func(o *Options) { o.HandshakeTimeout = 200 * time.Millisecond })
		if res.Error != ErrTimeout {
			t.Fatalf("got %+v", res)
		}
		if time.Since(start) > 3*time.Second {
			t.Fatal("handshake timeout not applied")
		}
		checkGolden(t, "slowloris", res)
	})
	t.Run("whole-job budget", func(t *testing.T) {
		srv := startRaw(t, func(c net.Conn) { _, _ = io.Copy(io.Discard, c) })
		start := time.Now()
		res, _ := run(t, srv, ca.pool, func(o *Options) { o.Budget = 200 * time.Millisecond })
		if res.Error != ErrTimeout || time.Since(start) > 3*time.Second {
			t.Fatalf("got %+v after %v", res, time.Since(start))
		}
	})
	t.Run("oversized chain hits read cap", func(t *testing.T) {
		srv := startTLS(t, baseServerConfig(ca.issue(t, certSpec{})))
		res, _ := run(t, srv, ca.pool, func(o *Options) { o.MaxReadBytes = 512 })
		if res.Error != ErrNotTLS {
			t.Fatalf("got %+v", res)
		}
		checkGolden(t, "oversized-chain", res)
	})
	t.Run("oversized chain from server", func(t *testing.T) {
		leaf := ca.issue(t, certSpec{})
		for len(leaf.Certificate) < 700 { // ~350 KiB of certificates, above the 256 KiB cap
			leaf.Certificate = append(leaf.Certificate, ca.cert.Raw)
		}
		srv := startTLS(t, baseServerConfig(leaf))
		res, _ := run(t, srv, ca.pool, nil)
		if res.Error != ErrNotTLS {
			t.Fatalf("got %+v", res)
		}
	})
	t.Run("plaintext server", func(t *testing.T) {
		srv := startRaw(t, func(c net.Conn) {
			_, _ = c.Write([]byte("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n"))
		})
		res, _ := run(t, srv, ca.pool, nil)
		if res.Error != ErrNotTLS {
			t.Fatalf("got %+v", res)
		}
		checkGolden(t, "plaintext", res)
	})
	t.Run("no common version", func(t *testing.T) {
		c := baseServerConfig(ca.issue(t, certSpec{}))
		c.MinVersion = tls.VersionTLS13
		srv := startTLS(t, c)
		res, _ := run(t, srv, ca.pool, func(o *Options) { o.maxVersion = tls.VersionTLS12 })
		if res.Error != ErrNoCommonParams {
			t.Fatalf("got %+v", res)
		}
	})
}

func TestNetworkErrorMapping(t *testing.T) {
	cases := []struct {
		name       string
		resolveErr error
		dialErr    error
		want       ErrorCode
	}{
		{"dns", fmt.Errorf("%w: nxdomain", netguard.ErrDNS), nil, ErrDNSFailed},
		{"dns timeout", fmt.Errorf("%w: %w", netguard.ErrDNS, context.DeadlineExceeded), nil, ErrTimeout},
		{"forbidden", netguard.ErrForbiddenAddress, nil, ErrNoPublicAddress},
		{"invalid host", netguard.ErrInvalidHost, nil, ErrInternal},
		{"other resolve", errors.New("boom"), nil, ErrInternal},
		{"dial forbidden", nil, netguard.ErrForbiddenAddress, ErrNoPublicAddress},
		{"dial wrapped forbidden", nil, &net.OpError{Op: "dial", Err: netguard.ErrForbiddenAddress}, ErrNoPublicAddress},
		{"dial refused", nil, &net.OpError{Op: "dial", Err: errors.New("connection refused")}, ErrConnectFailed},
		{"dial timeout", nil, &net.OpError{Op: "dial", Err: os.ErrDeadlineExceeded}, ErrTimeout},
		{"dial ctx", nil, context.DeadlineExceeded, ErrTimeout},
		{"dial canceled", nil, context.Canceled, ErrInternal},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fn := &fakeNet{ap: netip.MustParseAddrPort("127.0.0.1:1"), resolveErr: c.resolveErr, dialErr: c.dialErr}
			res := Check(context.Background(), host, Options{Network: fn, Roots: testAnchors(t)})
			if res.Error != c.want || res.Observation != nil {
				t.Fatalf("got %+v, want %s", res, c.want)
			}
		})
	}
}

func TestConnectRefusedOnClosedPort(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ap := netip.MustParseAddrPort(ln.Addr().String())
	_ = ln.Close()
	res := Check(context.Background(), host, Options{Network: &fakeNet{ap: ap}, Roots: testAnchors(t)})
	if res.Error != ErrConnectFailed {
		t.Fatalf("got %+v", res)
	}
}

func TestInvalidHostNeverResolves(t *testing.T) {
	fn := &fakeNet{}
	for _, h := range []string{"localhost", "127.0.0.1", "", "x.internal"} {
		if res := Check(context.Background(), h, Options{Network: fn, Roots: testAnchors(t)}); res.Error != ErrInternal {
			t.Fatalf("%q: %+v", h, res)
		}
	}
	if fn.resolves.Load() != 0 {
		t.Fatal("resolved an invalid host")
	}
}

func TestMissingNetworkIsInternal(t *testing.T) {
	if res := Check(context.Background(), host, Options{Roots: testAnchors(t)}); res.Error != ErrInternal {
		t.Fatalf("%+v", res)
	}
}

func TestCancelledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	fn := &fakeNet{ap: netip.MustParseAddrPort("127.0.0.1:1")}
	if res := Check(ctx, host, Options{Network: fn, Roots: testAnchors(t)}); res.Error != ErrInternal {
		t.Fatalf("%+v", res)
	}
	if fn.dials.Load() != 0 {
		t.Fatal("dialed with a cancelled context")
	}
}

func TestIPv6Family(t *testing.T) {
	ln, err := net.Listen("tcp", "[::1]:0")
	if err != nil {
		t.Skip("no IPv6 loopback")
	}
	ca := newCA(t, "ecdsa256")
	cfg := baseServerConfig(ca.issue(t, certSpec{}))
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_ = tls.Server(c, cfg).Handshake()
	}()
	defer ln.Close()
	res := Check(context.Background(), host, Options{
		Network: &fakeNet{ap: netip.MustParseAddrPort(ln.Addr().String())},
		Roots:   ca.pool,
		Now:     func() time.Time { return testNow },
	})
	if res.Observation == nil || res.Observation.ResolvedFamily != "ipv6" {
		t.Fatalf("%+v", res)
	}
}

func TestDefaultsApplied(t *testing.T) {
	o := Options{}.withDefaults()
	if o.Budget != DefaultBudget || o.HandshakeTimeout != DefaultHandshakeTimeout || o.MaxReadBytes != DefaultMaxReadBytes || o.Now == nil {
		t.Fatalf("%+v", o)
	}
	if o.maxVersion != tls.VersionTLS13 {
		t.Fatal("max version")
	}
}

// The response must not carry attacker-controlled free text (threat X1/I1): only the
// documented keys, no subject/issuer/SAN strings, no IPs.
func TestObservationJSONHasOnlyDocumentedKeys(t *testing.T) {
	ca := newCA(t, "ecdsa256")
	srv := startTLS(t, baseServerConfig(ca.issue(t, certSpec{dnsNames: []string{host, "<script>alert(1)</script>.evil"}})))
	res, _ := run(t, srv, ca.pool, nil)
	b, _ := json.Marshal(res)
	var m map[string]map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	var keys []string
	for k := range m["observation"] {
		keys = append(keys, k)
	}
	want := "cert cipherSuite kexGroup kexGroupId resolvedFamily tlsVersion x25519mlkem768"
	if got := strings.Join(sortStrings(keys), " "); got != want {
		t.Fatalf("keys = %s", got)
	}
	s := string(b)
	for _, bad := range []string{"script", "127.0.0.1", "Test CA", "evil"} {
		if strings.Contains(s, bad) {
			t.Fatalf("response leaks %q: %s", bad, s)
		}
	}
}

func sortStrings(s []string) []string {
	for i := range s {
		for j := i + 1; j < len(s); j++ {
			if s[j] < s[i] {
				s[i], s[j] = s[j], s[i]
			}
		}
	}
	return s
}
