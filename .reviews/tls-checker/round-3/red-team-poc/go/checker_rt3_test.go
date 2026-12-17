package checker

// Red-team PoC, tls-checker round 3. NOT part of the application test suite.
// Compiled into package checker via `go test -overlay` (see run-go-poc.sh); no application
// file is modified. Uses the package's own loopback helpers (startRaw, fakeNet, newCA, ...).
//
// Convention: each test asserts the SECURE / HONEST behaviour. A FAILING test = the attack worked.
// All traffic is loopback only. OpenSSL (>= 3.5, Homebrew) is used as a local test SERVER only.

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"quantumready/workers/tls/internal/trust"
)

func rt3OpenSSL(t *testing.T) string {
	t.Helper()
	bin, err := exec.LookPath("openssl")
	if err != nil {
		t.Skip("openssl not installed")
	}
	return bin
}

func rt3Run(t *testing.T, bin, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command(bin, args...)
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("openssl %v: %v\n%s", args, err, out)
	}
}

// rt3Chain creates, with the openssl CLI, an ECDSA P-256 root and an RSA-<bits> leaf for
// `host` signed by it (valid now, serverAuth, SAN). Returns the dir and the root as anchors.
func rt3Chain(t *testing.T, bin string, bits int) (string, *trust.Anchors) {
	t.Helper()
	dir := t.TempDir()
	rt3Run(t, bin, dir, "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", "ca.key")
	rt3Run(t, bin, dir, "req", "-x509", "-new", "-key", "ca.key", "-subj", "/CN=RT3 Test Root", "-days", "30",
		"-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-out", "ca.pem")
	rt3Run(t, bin, dir, "genrsa", "-out", "leaf.key", fmt.Sprint(bits))
	rt3Run(t, bin, dir, "req", "-new", "-key", "leaf.key", "-subj", "/CN="+host, "-out", "leaf.csr")
	if err := os.WriteFile(filepath.Join(dir, "ext.cnf"),
		[]byte("subjectAltName=DNS:"+host+"\nextendedKeyUsage=serverAuth\nkeyUsage=critical,digitalSignature,keyEncipherment\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rt3Run(t, bin, dir, "x509", "-req", "-in", "leaf.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial",
		"-days", "30", "-sha256", "-extfile", "ext.cnf", "-out", "leaf.pem")
	raw, err := os.ReadFile(filepath.Join(dir, "ca.pem"))
	if err != nil {
		t.Fatal(err)
	}
	blk, _ := pem.Decode(raw)
	ca, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	anchors, err := trust.FromCerts(ca)
	if err != nil {
		t.Fatal(err)
	}
	return dir, anchors
}

func rt3FreePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

// RT3-C1: an honest server whose certificate key is RSA-512 or RSA-768 (the textbook
// tls.cert.weak-key positive; plan §4: weak_key caps the grade at F) is NOT graded.
// Since round 3 every local abort after valid TLS bytes is the ungraded handshake_aborted,
// and Go >= 1.24 crypto/rsa refuses keys < 1024 bits during the handshake (rsa1024min), so
// the weakest keys on the internet are published as "No grade was given; please try again later".
// Control: RSA-1024 on the same server is observed (keySizeBits 1024) and graded F.
func TestRT3_SubKiloBitRSALeafEscapesF(t *testing.T) {
	bin := rt3OpenSSL(t)
	for _, tc := range []struct {
		bits    int
		version string
	}{
		{512, "-tls1_2"}, {768, "-tls1_2"}, {768, "-tls1_3"}, {512, "-tls1_3"}, {1024, "-tls1_2"}, {1024, "-tls1_3"},
	} {
		t.Run(fmt.Sprintf("RSA-%d%s", tc.bits, tc.version), func(t *testing.T) {
			dir, anchors := rt3Chain(t, bin, tc.bits)
			port := rt3FreePort(t)
			cmd := exec.Command(bin, "s_server", "-accept", fmt.Sprintf("127.0.0.1:%d", port),
				"-cert", filepath.Join(dir, "leaf.pem"), "-key", filepath.Join(dir, "leaf.key"),
				"-cipher", "ALL:@SECLEVEL=0", tc.version, "-quiet")
			cmd.Dir = dir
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
					t.Fatal("s_server did not start")
				}
			}
			res := Check(context.Background(), host, Options{Network: &fakeNet{ap: ap}, Roots: anchors})
			if res.Observation != nil {
				t.Logf("RSA-%d %s: observed tls=%s suite=%s key=%s/%d chainValid=%v -> graded (weak_key => F)",
					tc.bits, tc.version, res.Observation.TLSVersion, res.Observation.CipherSuite,
					res.Observation.Cert.PublicKeyAlgorithm, res.Observation.Cert.KeySizeBits, res.Observation.Cert.ChainValid)
				return
			}
			graded := res.Error == ErrNotTLS || res.Error == ErrNoCommonParams
			t.Logf("RSA-%d %s: error=%q graded=%v", tc.bits, tc.version, res.Error, graded)
			if !graded {
				t.Errorf("ATTACK WORKED: honest server with an RSA-%d certificate (%s) gets ungraded %q instead of F (weak_key)",
					tc.bits, tc.version, res.Error)
			}
		})
	}
}

// RT3-C2: a malicious operator of a weak server (TLS 1.0, RSA key transport, RSA-1024, expired
// certificate: 5 independent F reasons) completes everything up to and including the
// certificate, so every weakness is positively observed, and then answers our client's second
// flight with internal_error(80). The published result is the ungraded handshake_aborted.
// Whether this is acceptable is a design ruling (DA-9: "any alert after the certificate"), so
// this test documents the laundering cost: one alert byte.
func TestRT3_WeakServerLaundersFWithOneAlertAfterCertificate(t *testing.T) {
	ca := newCA(t, "ecdsa256")
	leaf := ca.issue(t, certSpec{key: "rsa1024", notAfter: testNow.Add(-48 * time.Hour)})
	cfg := &tls.Config{
		Certificates: []tls.Certificate{leaf},
		MinVersion:   tls.VersionTLS10, MaxVersion: tls.VersionTLS10,
		CipherSuites: []uint16{tls.TLS_RSA_WITH_AES_128_CBC_SHA},
	}
	// Control: without the trick, the same server is observed and graded.
	ctl := startTLS(t, cfg)
	cres, _ := run(t, ctl, ca.pool, nil)
	if cres.Observation == nil {
		t.Fatalf("control: want an observation, got %+v", cres)
	}
	t.Logf("control: tls=%s suite=%s kex=%s key=%d (graded F)", cres.Observation.TLSVersion,
		cres.Observation.CipherSuite, cres.Observation.KexGroup, cres.Observation.Cert.KeySizeBits)

	srv := startRaw(t, func(c net.Conn) {
		_ = tls.Server(&rt3AlertAfterFlight{Conn: c, desc: 80}, cfg).Handshake()
	})
	res, _ := run(t, srv, ca.pool, nil)
	t.Logf("with internal_error after the certificate: error=%q", res.Error)
	if res.Error == ErrHandshakeAborted {
		t.Errorf("ATTACK WORKED (design-level): a TLS 1.0/RSA-kex/RSA-1024/expired server escapes F with one alert after its certificate")
	}
}

type rt3AlertAfterFlight struct {
	net.Conn
	desc  byte
	wrote bool
}

func (a *rt3AlertAfterFlight) Write(p []byte) (int, error) { a.wrote = true; return a.Conn.Write(p) }
func (a *rt3AlertAfterFlight) Read(p []byte) (int, error) {
	if a.wrote {
		_, _ = a.Conn.Write([]byte{0x15, 0x03, 0x01, 0x00, 0x02, 0x02, a.desc})
		_ = a.Conn.Close()
		return 0, net.ErrClosed
	}
	return a.Conn.Read(p)
}

// RT3-C3 (control): the "good server looks bad" direction. Rule 1 (oversized handshake message
// -> not_tls, F) and rule 5 (non-TLS first bytes -> F) need bytes from the target itself; a
// CertificateRequest cannot exceed Go's 64 KiB non-certificate cap unless its CA list is within
// ~24 bytes of the protocol maximum (uint16). An honest server with a large but legal mTLS CA
// list (here ~60 KiB of CA names, e.g. an eIDAS/PSD2 trust list) must stay ungraded.
func TestRT3_LargeCertificateRequestCAListStaysUngraded(t *testing.T) {
	ca := newCA(t, "ecdsa256")
	pool := x509.NewCertPool()
	extra := newCA(t, "ecdsa256")
	n := 0
	for size := 0; size < 60<<10; size += len(extra.cert.RawSubject) {
		pool.AddCert(extra.cert)
		n++
		extra = newCA(t, "ecdsa256")
	}
	for _, v := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		cfg := baseServerConfig(ca.issue(t, certSpec{}))
		cfg.MaxVersion = v
		cfg.ClientAuth = tls.RequireAnyClientCert
		cfg.ClientCAs = pool
		srv := startTLS(t, cfg)
		res, _ := run(t, srv, ca.pool, nil)
		t.Logf("version %x, %d CA names: error=%q", v, n, res.Error)
		if res.Error == ErrNotTLS || res.Error == ErrNoCommonParams {
			t.Errorf("ATTACK WORKED: an honest mTLS server with a large CA list is graded F (%q)", res.Error)
		}
	}
}
