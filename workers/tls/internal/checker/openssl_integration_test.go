//go:build integration

package checker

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
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Cross-checks the Go observation against OpenSSL >= 3.5 (ADR 0001: OpenSSL is a test
// cross-check only). Without OpenSSL 3.5 the tests skip, EXCEPT when QR_REQUIRE_OPENSSL=1
// (set by CI and by `npm run go:integration`): then a missing or old OpenSSL is a failure,
// so the acceptance criterion can never pass on a silent skip (TE-tls-checker-12).
// Keys are written to a per-test temp dir and never committed.

var opensslVersionRe = regexp.MustCompile(`^OpenSSL (\d+)\.(\d+)`)

// checkOpenSSLVersion returns nil if `openssl version` output names OpenSSL >= 3.5.
func checkOpenSSLVersion(out string) error {
	m := opensslVersionRe.FindStringSubmatch(strings.TrimSpace(out))
	if m == nil {
		return fmt.Errorf("not OpenSSL: %q", strings.TrimSpace(out))
	}
	major, _ := strconv.Atoi(m[1])
	minor, _ := strconv.Atoi(m[2])
	if major < 3 || (major == 3 && minor < 5) {
		return fmt.Errorf("need OpenSSL >= 3.5, have %s", strings.TrimSpace(out))
	}
	return nil
}

// opensslRequired reports whether a missing OpenSSL must fail instead of skip.
func opensslRequired(getenv func(string) string) bool { return getenv("QR_REQUIRE_OPENSSL") == "1" }

func skipOrFail(t *testing.T, format string, args ...any) {
	t.Helper()
	if opensslRequired(os.Getenv) {
		t.Fatalf("QR_REQUIRE_OPENSSL=1: "+format, args...)
	}
	t.Skipf(format, args...)
}

func requireOpenSSL35(t *testing.T) string {
	t.Helper()
	bin, err := exec.LookPath("openssl")
	if err != nil {
		skipOrFail(t, "openssl not installed")
	}
	out, err := exec.Command(bin, "version").Output()
	if err != nil {
		skipOrFail(t, "openssl version failed: %v", err)
	}
	if err := checkOpenSSLVersion(string(out)); err != nil {
		skipOrFail(t, "%v", err)
	}
	return bin
}

func TestOpenSSLVersionGate(t *testing.T) {
	for out, ok := range map[string]bool{
		"OpenSSL 3.5.0 8 Apr 2025":                          true,
		"OpenSSL 3.6.1 1 Oct 2026":                          true,
		"OpenSSL 4.1.1 1 Dec 2026 (Library: OpenSSL 4.1.1)": true,
		"OpenSSL 3.4.9 1 Jan 2026":                          false,
		"OpenSSL 3.0.13 30 Jan 2024":                        false,
		"OpenSSL 1.1.1w 11 Sep 2023":                        false,
		"LibreSSL 3.9.0":                                    false,
		"":                                                  false,
	} {
		if got := checkOpenSSLVersion(out) == nil; got != ok {
			t.Errorf("%q: ok=%v, want %v", out, got, ok)
		}
	}
	if !opensslRequired(func(string) string { return "1" }) || opensslRequired(func(string) string { return "" }) {
		t.Fatal("QR_REQUIRE_OPENSSL parsing")
	}
}

func writePEM(t *testing.T, dir string, cert tls.Certificate) (certFile, keyFile string) {
	t.Helper()
	certFile, keyFile = filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	der, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certFile, keyFile
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func startOpenSSLServer(t *testing.T, bin, groups string, cert tls.Certificate) netip.AddrPort {
	t.Helper()
	certFile, keyFile := writePEM(t, t.TempDir(), cert)
	port := freePort(t)
	cmd := exec.Command(bin, "s_server", "-accept", fmt.Sprintf("127.0.0.1:%d", port),
		"-cert", certFile, "-key", keyFile, "-groups", groups, "-tls1_3", "-quiet")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	ap := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(port))
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if c, err := net.DialTimeout("tcp", ap.String(), 200*time.Millisecond); err == nil {
			_ = c.Close()
			return ap
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("openssl s_server did not start")
	return ap
}

func TestOpenSSLServerX25519MLKEM768(t *testing.T) {
	bin := requireOpenSSL35(t)
	ca := newCA(t, "ecdsa256")
	ap := startOpenSSLServer(t, bin, "X25519MLKEM768", ca.issue(t, certSpec{}))
	res := Check(context.Background(), host, Options{Network: &fakeNet{ap: ap}, Roots: ca.pool, Now: func() time.Time { return testNow }})
	if res.Observation == nil {
		t.Fatalf("error %q", res.Error)
	}
	if res.Observation.KexGroup != "X25519MLKEM768" || !res.Observation.X25519MLKEM768 || res.Observation.TLSVersion != "1.3" {
		t.Fatalf("%+v", res.Observation)
	}
	if !res.Observation.Cert.ChainValid || !res.Observation.Cert.HostnameMatch {
		t.Fatalf("%+v", res.Observation.Cert)
	}
}

func TestOpenSSLServerClassicalOnly(t *testing.T) {
	bin := requireOpenSSL35(t)
	ca := newCA(t, "ecdsa256")
	ap := startOpenSSLServer(t, bin, "X25519", ca.issue(t, certSpec{}))
	res := Check(context.Background(), host, Options{Network: &fakeNet{ap: ap}, Roots: ca.pool, Now: func() time.Time { return testNow }})
	if res.Observation == nil || res.Observation.KexGroup != "X25519" || res.Observation.X25519MLKEM768 {
		t.Fatalf("%+v", res)
	}
}

// openssl s_client against our Go test server must agree with what Check observes.
func TestOpenSSLClientAgreesWithGoObservation(t *testing.T) {
	bin := requireOpenSSL35(t)
	ca := newCA(t, "ecdsa256")
	cfg := baseServerConfig(ca.issue(t, certSpec{}))
	cfg.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
	srv := startTLS(t, cfg)

	res := Check(context.Background(), host, Options{Network: &fakeNet{ap: srv.addrPort()}, Roots: ca.pool, Now: func() time.Time { return testNow }})
	if res.Observation == nil {
		t.Fatalf("error %q", res.Error)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "s_client", "-connect", srv.addrPort().String(),
		"-servername", host, "-groups", "X25519MLKEM768", "-brief")
	cmd.Stdin = strings.NewReader("")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("s_client: %v\n%s", err, out)
	}
	m := regexp.MustCompile(`(?i)group: (\S+)`).FindSubmatch(out)
	if m == nil {
		t.Fatalf("no negotiated group in s_client output:\n%s", out)
	}
	if got := string(m[1]); got != res.Observation.KexGroup {
		t.Fatalf("openssl says %s, Go observed %s", got, res.Observation.KexGroup)
	}
}

// SEC-tls-checker-27: a real OpenSSL server with an RSA-768 leaf, on TLS 1.2 and TLS 1.3, is
// the graded cert_key_too_small (one dial), never the ungraded handshake_aborted. The key and
// certificate are generated into a per-test temp dir and never committed.
func TestSEC27_OpenSSLServerRSA768LeafIsCertKeyTooSmall(t *testing.T) {
	bin := requireOpenSSL35(t)
	dir := t.TempDir()
	keyFile, certFile := filepath.Join(dir, "key.pem"), filepath.Join(dir, "cert.pem")
	gen := exec.Command(bin, "req", "-x509", "-newkey", "rsa:768", "-nodes", "-keyout", keyFile, "-out", certFile,
		"-days", "30", "-subj", "/CN="+host, "-addext", "subjectAltName=DNS:"+host)
	if out, err := gen.CombinedOutput(); err != nil {
		t.Fatalf("openssl could not create the RSA-768 test certificate: %v\n%s", err, out)
	}
	for _, proto := range []string{"-tls1_2", "-tls1_3"} {
		t.Run(proto, func(t *testing.T) {
			port := freePort(t)
			cmd := exec.Command(bin, "s_server", "-accept", fmt.Sprintf("127.0.0.1:%d", port),
				"-cert", certFile, "-key", keyFile, "-cipher", "ALL:@SECLEVEL=0", proto, "-quiet")
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				_ = cmd.Process.Kill()
				_ = cmd.Wait()
			})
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
			res := Check(context.Background(), host, Options{Network: fn, Roots: testAnchors(t), Now: func() time.Time { return testNow }})
			if res.Observation != nil || res.Error != ErrCertKeyTooSmall {
				t.Fatalf("got %+v, want error %q", res, ErrCertKeyTooSmall)
			}
			if fn.dials.Load() != 1 {
				t.Fatalf("dials=%d", fn.dials.Load())
			}
		})
	}
}
