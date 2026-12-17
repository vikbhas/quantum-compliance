package checker

// Round-4 test-engineer adversarial tests (tls-checker). Run through -overlay by run-go.sh;
// no application file is touched. Identifiers carry a te4 prefix to avoid collisions.
//
// All RSA keys below 1024 bits are synthetic detection INPUTS (tls.cert.weak-key): the server
// signs with an unrelated key, and our client refuses the leaf key size before using it.

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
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

// te4RSAPubBits returns an RSA public key whose modulus has exactly `bits` bits (any bit
// length, not only multiples of 8).
func te4RSAPubBits(bits int) *rsa.PublicKey {
	n := make([]byte, (bits+7)/8)
	_, _ = rand.Read(n)
	top := uint(bits-1) % 8
	n[0] &= byte(1<<(top+1)) - 1
	n[0] |= 1 << top
	n[len(n)-1] |= 1
	return &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: 65537}
}

func te4Server(t *testing.T, ca *testCA, pub any, signer string, minV, maxV, suite uint16, auth tls.ClientAuthType) *testServer {
	t.Helper()
	der := r4LeafWithPub(t, ca, pub)
	cfg := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: newKey(t, signer)}},
		MinVersion: minV, MaxVersion: maxV, ClientAuth: auth}
	if suite != 0 {
		cfg.CipherSuites = []uint16{suite}
	}
	return startTLS(t, cfg)
}

// Legacy protocol versions with a sub-1024 leaf: TLS 1.0/1.1 sign the ServerKeyExchange with
// PKCS#1 v1.5 MD5+SHA1 and RSA-kex encrypts under the leaf key. Both must be cert_key_too_small.
func TestTE4_LegacyVersionsSubKiloBitLeaf(t *testing.T) {
	ca := newCA(t, "ecdsa256")
	for _, v := range []uint16{tls.VersionTLS10, tls.VersionTLS11} {
		for _, s := range []uint16{tls.TLS_RSA_WITH_AES_128_CBC_SHA, tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA} {
			for _, bits := range []int{512, 768} {
				t.Run(fmt.Sprintf("v%04x-%s-rsa%d", v, tls.CipherSuiteName(s), bits), func(t *testing.T) {
					srv := te4Server(t, ca, te4RSAPubBits(bits), "rsa2048", v, v, s, tls.NoClientCert)
					res, fn := run(t, srv, ca.pool, func(o *Options) { o.maxVersion = v })
					if res.Error != ErrCertKeyTooSmall {
						t.Fatalf("got %+v, want %q", res, ErrCertKeyTooSmall)
					}
					r4AssertOneHandshake(t, srv, fn)
				})
			}
		}
	}
}

// Non-byte-aligned moduli and the 1024 boundary, end to end. crypto/rsa checks N.BitLen(),
// so 1017/1020/1023 are refused (cert_key_too_small). A 1024-bit synthetic key passes the size
// check and then fails signature verification / decryption: that is NOT a small key, so it
// must stay handshake_aborted (kills a `<= 1024` mutant end to end).
func TestTE4_BitLengthBoundaryEndToEnd(t *testing.T) {
	ca := newCA(t, "ecdsa256")
	cases := []struct {
		name  string
		maxV  uint16
		suite uint16
	}{
		{"tls12-ecdhe", tls.VersionTLS12, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256},
		{"tls12-rsakex", tls.VersionTLS12, tls.TLS_RSA_WITH_AES_128_GCM_SHA256},
		{"tls13", tls.VersionTLS13, 0},
	}
	for _, bits := range []int{1017, 1020, 1023, 1024, 1032} {
		for _, c := range cases {
			t.Run(fmt.Sprintf("rsa%d-%s", bits, c.name), func(t *testing.T) {
				pub := te4RSAPubBits(bits)
				if pub.N.BitLen() != bits {
					t.Fatalf("synthetic key has %d bits", pub.N.BitLen())
				}
				srv := te4Server(t, ca, pub, "rsa2048", tls.VersionTLS10, c.maxV, c.suite, tls.NoClientCert)
				res, fn := run(t, srv, ca.pool, nil)
				want := ErrCertKeyTooSmall
				if bits >= 1024 {
					want = ErrHandshakeAborted
				}
				if res.Observation != nil || res.Error != want {
					t.Fatalf("got %+v, want %q", res, want)
				}
				r4AssertOneHandshake(t, srv, fn)
			})
		}
	}
}

// Negative fixtures: a sub-1024 RSA key that is NOT the leaf (an extra chain certificate) must
// not produce cert_key_too_small; the handshake succeeds and is observed.
func TestTE4_SmallRSAKeyInChainButNotLeaf(t *testing.T) {
	ca := newCA(t, "ecdsa256")
	for _, leafKey := range []string{"ecdsa256", "rsa2048"} {
		for _, maxV := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
			t.Run(fmt.Sprintf("%s-%04x", leafKey, maxV), func(t *testing.T) {
				leaf := ca.issue(t, certSpec{key: leafKey, dnsNames: []string{host}})
				extra := r4LeafWithPub(t, ca, te4RSAPubBits(512))
				leaf.Certificate = append(leaf.Certificate, extra)
				srv := startTLS(t, &tls.Config{Certificates: []tls.Certificate{leaf}, MinVersion: tls.VersionTLS10, MaxVersion: maxV})
				res, fn := run(t, srv, ca.pool, nil)
				if res.Observation == nil {
					t.Fatalf("got %+v, want an observation (small key is not the leaf)", res)
				}
				r4AssertOneHandshake(t, srv, fn)
			})
		}
	}
}

// Negative: a non-RSA leaf whose handshake fails after the certificate (server signs with a
// key that does not match the leaf) is handshake_aborted, never cert_key_too_small. Kills a
// mutant that drops the `leafRSABits > 0` bound, end to end.
func TestTE4_NonRSALeafFailingAfterCertIsNotCertKeyTooSmall(t *testing.T) {
	ca := newCA(t, "ecdsa256")
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, maxV := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		t.Run(fmt.Sprintf("ecdsa-%04x", maxV), func(t *testing.T) {
			srv := te4Server(t, ca, &other.PublicKey, "ecdsa256", tls.VersionTLS10, maxV, 0, tls.NoClientCert)
			res, fn := run(t, srv, ca.pool, nil)
			if res.Error != ErrHandshakeAborted {
				t.Fatalf("got %+v, want %q", res, ErrHandshakeAborted)
			}
			r4AssertOneHandshake(t, srv, fn)
		})
	}
}

// mTLS variants beyond the builder's TLS 1.2 RSA-kex + RequestClientCert case.
func TestTE4_SubKiloBitWithClientAuthVariants(t *testing.T) {
	ca := newCA(t, "ecdsa256")
	for _, c := range []struct {
		name  string
		maxV  uint16
		suite uint16
		auth  tls.ClientAuthType
	}{
		{"tls12-ecdhe-require", tls.VersionTLS12, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, tls.RequireAnyClientCert},
		{"tls12-rsakex-require", tls.VersionTLS12, tls.TLS_RSA_WITH_AES_128_GCM_SHA256, tls.RequireAnyClientCert},
		{"tls13-require", tls.VersionTLS13, 0, tls.RequireAnyClientCert},
		{"tls13-request", tls.VersionTLS13, 0, tls.RequestClientCert},
		{"tls10-rsakex-request", tls.VersionTLS10, tls.TLS_RSA_WITH_AES_128_CBC_SHA, tls.RequestClientCert},
	} {
		t.Run(c.name, func(t *testing.T) {
			srv := te4Server(t, ca, te4RSAPubBits(768), "rsa2048", tls.VersionTLS10, c.maxV, c.suite, c.auth)
			res, fn := run(t, srv, ca.pool, func(o *Options) { o.maxVersion = c.maxV })
			if res.Error != ErrCertKeyTooSmall {
				t.Fatalf("got %+v, want %q", res, ErrCertKeyTooSmall)
			}
			r4AssertOneHandshake(t, srv, fn)
		})
	}
}

// Read cap (rule 1) still wins over rule 2a: a sub-1024 leaf followed by a chain bigger than the
// read cap is the cert-chain bomb (not_tls). Both are F; this pins the documented order.
func TestTE4_ChainBombWithSmallLeafIsNotTLS(t *testing.T) {
	ca := newCA(t, "ecdsa256")
	leaf := r4LeafWithPub(t, ca, te4RSAPubBits(768))
	chain := [][]byte{leaf}
	pad := r4LeafWithPub(t, ca, te4RSAPubBits(4096))
	for i := 0; len(chain)*len(pad) < 300<<10; i++ {
		chain = append(chain, pad)
	}
	srv := startTLS(t, &tls.Config{Certificates: []tls.Certificate{{Certificate: chain, PrivateKey: newKey(t, "rsa2048")}},
		MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS12})
	res, fn := run(t, srv, ca.pool, nil)
	if res.Error != ErrNotTLS {
		t.Fatalf("got %+v, want %q", res, ErrNotTLS)
	}
	r4AssertOneHandshake(t, srv, fn)
}

// Unusual algorithm at the other end: crypto/tls refuses RSA leaves above 8192 bits BEFORE
// VerifyConnection runs, so the leaf is never recorded. This documents the outcome
// (ungraded handshake_aborted); it is pre-existing behaviour, not caused by round 4.
func TestTE4_HugeRSALeafIsUngraded(t *testing.T) {
	ca := newCA(t, "ecdsa256")
	srv := te4Server(t, ca, te4RSAPubBits(8200), "rsa2048", tls.VersionTLS10, tls.VersionTLS13, 0, tls.NoClientCert)
	res, fn := run(t, srv, ca.pool, nil)
	t.Logf("RSA-8200 leaf: %+v", res)
	if res.Error != ErrHandshakeAborted {
		t.Fatalf("got %+v; expected the documented handshake_aborted", res)
	}
	r4AssertOneHandshake(t, srv, fn)
}

// ---- Real-world-style samples against openssl s_server (skipped if openssl is missing) ----

func te4OpenSSL(t *testing.T) string {
	t.Helper()
	bin, err := exec.LookPath("openssl")
	if err != nil {
		t.Skip("openssl not found")
	}
	return bin
}

func te4OpenSSLRun(t *testing.T, bin, keySpec string, args ...string) Result {
	t.Helper()
	dir := t.TempDir()
	keyFile, certFile := filepath.Join(dir, "key.pem"), filepath.Join(dir, "cert.pem")
	gen := exec.Command(bin, "req", "-x509", "-newkey", keySpec, "-nodes", "-keyout", keyFile, "-out", certFile,
		"-days", "30", "-subj", "/CN="+host, "-addext", "subjectAltName=DNS:"+host)
	if strings.Contains(keySpec, "rsa_keygen_bits") {
		k := exec.Command(bin, "genpkey", "-algorithm", "RSA", "-pkeyopt", keySpec, "-out", keyFile)
		if out, err := k.CombinedOutput(); err != nil {
			t.Fatalf("genpkey: %v\n%s", err, out)
		}
		gen = exec.Command(bin, "req", "-x509", "-key", keyFile, "-out", certFile,
			"-days", "30", "-subj", "/CN="+host, "-addext", "subjectAltName=DNS:"+host)
	}
	if out, err := gen.CombinedOutput(); err != nil {
		t.Fatalf("openssl req: %v\n%s", err, out)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	_ = l.Close()
	argv := append([]string{"s_server", "-accept", fmt.Sprintf("127.0.0.1:%d", port), "-cert", certFile, "-key", keyFile, "-quiet"}, args...)
	cmd := exec.Command(bin, argv...)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	ap := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(port))
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		if c, err := net.DialTimeout("tcp", ap.String(), 200*time.Millisecond); err == nil {
			_ = c.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("openssl s_server did not start")
		}
	}
	fn := &fakeNet{ap: ap}
	res := Check(context.Background(), host, Options{Network: fn, Roots: testAnchors(t), Now: func() time.Time { return time.Now() }})
	if fn.dials.Load() != 1 {
		t.Fatalf("dials=%d", fn.dials.Load())
	}
	return res
}

func TestTE4_OpenSSLRealWorldSamples(t *testing.T) {
	bin := te4OpenSSL(t)
	for _, c := range []struct {
		name    string
		key     string
		args    []string
		want    ErrorCode // "" = observation expected
		wantAlg string
		bits    int
	}{
		{"rsa512-tls12-ecdhe", "rsa:512", []string{"-tls1_2", "-cipher", "ECDHE-RSA-AES128-GCM-SHA256:@SECLEVEL=0"}, ErrCertKeyTooSmall, "", 0},
		{"rsa768-tls12-rsakex-verify", "rsa:768", []string{"-tls1_2", "-cipher", "AES128-SHA:@SECLEVEL=0", "-verify", "1"}, ErrCertKeyTooSmall, "", 0},
		{"rsa768-tls10-legacy", "rsa:768", []string{"-tls1", "-cipher", "ALL:@SECLEVEL=0"}, ErrCertKeyTooSmall, "", 0},
		{"rsa1023-tls12", "rsa_keygen_bits:1023", []string{"-tls1_2", "-cipher", "ALL:@SECLEVEL=0"}, ErrCertKeyTooSmall, "", 0},
		{"rsa768-tls13-verify", "rsa:768", []string{"-tls1_3", "-cipher", "ALL:@SECLEVEL=0", "-Verify", "1"}, ErrCertKeyTooSmall, "", 0},
		// Controls (negative): must be observed, never cert_key_too_small.
		{"rsa1024-tls12", "rsa:1024", []string{"-tls1_2", "-cipher", "ALL:@SECLEVEL=0"}, "", "RSA", 1024},
		{"rsa2048-tls13-verify", "rsa:2048", []string{"-tls1_3", "-verify", "1"}, "", "RSA", 2048},
		{"ecp256-tls12", "ec:" + te4ECParam(t, bin), []string{"-tls1_2"}, "", "ECDSA", 256},
	} {
		t.Run(c.name, func(t *testing.T) {
			res := te4OpenSSLRun(t, bin, c.key, c.args...)
			t.Logf("%s: obs=%v err=%q", c.name, res.Observation != nil, res.Error)
			if c.want != "" {
				if res.Observation != nil || res.Error != c.want {
					t.Fatalf("got %+v, want %q", res, c.want)
				}
				return
			}
			if res.Observation == nil {
				t.Fatalf("got %+v, want an observation", res)
			}
			if res.Observation.Cert.PublicKeyAlgorithm != c.wantAlg || res.Observation.Cert.KeySizeBits != c.bits {
				t.Fatalf("cert = %+v", res.Observation.Cert)
			}
		})
	}
}

func te4ECParam(t *testing.T, bin string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "p256.pem")
	if out, err := exec.Command(bin, "ecparam", "-name", "prime256v1", "-out", p).CombinedOutput(); err != nil {
		t.Fatalf("ecparam: %v\n%s", err, out)
	}
	return p
}

// Negative: the leaf is RSA-2048 and an extra chain certificate is RSA-512, and the handshake
// fails after the certificate (server signs with an unrelated key). The small key is not the
// leaf, so this must be handshake_aborted. Kills a mutant that scans the whole chain for a
// small RSA key (survives the builder's tests: TestSEC27_LeafRSABits has no
// "big leaf, small intermediate" row).
func TestTE4_SmallIntermediateWithFailingHandshakeIsNotCertKeyTooSmall(t *testing.T) {
	ca := newCA(t, "ecdsa256")
	for _, maxV := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		t.Run(fmt.Sprintf("%04x", maxV), func(t *testing.T) {
			leaf := r4LeafWithPub(t, ca, te4RSAPubBits(2048))
			extra := r4LeafWithPub(t, ca, te4RSAPubBits(512))
			srv := startTLS(t, &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{leaf, extra}, PrivateKey: newKey(t, "rsa2048")}},
				MinVersion: tls.VersionTLS10, MaxVersion: maxV,
				CipherSuites: []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256}})
			res, fn := run(t, srv, ca.pool, nil)
			if res.Error != ErrHandshakeAborted {
				t.Fatalf("got %+v, want %q", res, ErrHandshakeAborted)
			}
			r4AssertOneHandshake(t, srv, fn)
		})
	}
}

// A self-signed (untrusted) sub-1024 leaf, as on embedded devices, in-process. The builder's
// in-process cases all use a trusted CA; only the OpenSSL integration test (tag `integration`)
// covers an untrusted leaf, so `go test ./...` alone does not kill a mutant that records the
// size only for trusted chains.
func TestTE4_UntrustedSubKiloBitLeafInProcess(t *testing.T) {
	ca := newCA(t, "ecdsa256")
	other := newCA(t, "ecdsa256") // client trusts `other`, not `ca`
	for _, maxV := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		t.Run(fmt.Sprintf("%04x", maxV), func(t *testing.T) {
			srv := te4Server(t, ca, te4RSAPubBits(768), "rsa2048", tls.VersionTLS10, maxV, 0, tls.NoClientCert)
			res, fn := run(t, srv, other.pool, nil)
			if res.Error != ErrCertKeyTooSmall {
				t.Fatalf("got %+v, want %q", res, ErrCertKeyTooSmall)
			}
			r4AssertOneHandshake(t, srv, fn)
		})
	}
}

// Unusual algorithm: an RSASSA-PSS-only SPKI (OID id-RSASSA-PSS) leaf. crypto/x509 does not
// parse that key type, so the leaf is never recorded. Documents the outcome for a small (768)
// and a normal (2048) PSS key; it is NOT caused by round 4.
func TestTE4_OpenSSLRSAPSSLeaf(t *testing.T) {
	bin := te4OpenSSL(t)
	for _, bits := range []string{"768", "2048"} {
		t.Run("rsa-pss-"+bits, func(t *testing.T) {
			dir := t.TempDir()
			keyFile := filepath.Join(dir, "k.pem")
			if out, err := exec.Command(bin, "genpkey", "-algorithm", "RSA-PSS", "-pkeyopt", "rsa_keygen_bits:"+bits, "-out", keyFile).CombinedOutput(); err != nil {
				t.Skipf("genpkey RSA-PSS: %v %s", err, out)
			}
			res := te4OpenSSLRunWithKey(t, bin, keyFile, "-tls1_3", "-cipher", "ALL:@SECLEVEL=0")
			t.Logf("RSA-PSS-%s TLS 1.3: obs=%v err=%q", bits, res.Observation != nil, res.Error)
			if res.Error != ErrNoCommonParams {
				t.Fatalf("documented outcome changed: %+v", res)
			}
		})
	}
}

func te4OpenSSLRunWithKey(t *testing.T, bin, keyFile string, args ...string) Result {
	t.Helper()
	certFile := filepath.Join(filepath.Dir(keyFile), "c.pem")
	if out, err := exec.Command(bin, "req", "-x509", "-key", keyFile, "-out", certFile, "-days", "30",
		"-subj", "/CN="+host, "-addext", "subjectAltName=DNS:"+host).CombinedOutput(); err != nil {
		t.Fatalf("req: %v\n%s", err, out)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	_ = l.Close()
	cmd := exec.Command(bin, append([]string{"s_server", "-accept", fmt.Sprintf("127.0.0.1:%d", port), "-cert", certFile, "-key", keyFile, "-quiet"}, args...)...)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	ap := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(port))
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		if c, err := net.DialTimeout("tcp", ap.String(), 200*time.Millisecond); err == nil {
			_ = c.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("openssl s_server did not start")
		}
	}
	fn := &fakeNet{ap: ap}
	return Check(context.Background(), host, Options{Network: fn, Roots: testAnchors(t), Now: time.Now})
}
