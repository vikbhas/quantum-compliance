package checker

// Red-team PoC, tls-checker round 4. NOT part of the application test suite.
// Compiled into package checker via `go test -overlay` (see run-go-poc.sh); no application
// file is modified. Uses the package's own loopback helpers (startRaw, startTLS, fakeNet, newCA,
// r4SyntheticRSAPub, r4LeafWithPub, baseServerConfig, host).
//
// Convention: each test asserts the SECURE / HONEST behaviour. A FAILING test = the attack worked.
// All traffic is loopback only. OpenSSL is used as a local test SERVER / key generator only.
// Keys are generated at test time into t.TempDir(); nothing is written to the repository.

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"quantumready/workers/tls/internal/trust"
)

// ---------------------------------------------------------------------------------------------
// Raw TLS 1.2 server: ServerHello + Certificate(leaf DER) + <tail>. Lets us choose exactly what
// follows the Certificate message, which a crypto/tls server cannot do.
// ---------------------------------------------------------------------------------------------

func rt4Record(typ byte, body []byte) []byte {
	out := []byte{typ, 0x03, 0x03, 0, 0}
	binary.BigEndian.PutUint16(out[3:], uint16(len(body)))
	return append(out, body...)
}

func rt4HS(typ byte, body []byte) []byte {
	out := []byte{typ, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	return append(out, body...)
}

func rt4ServerHello12(suite uint16) []byte {
	b := []byte{0x03, 0x03}
	rnd := make([]byte, 32)
	_, _ = rand.Read(rnd)
	b = append(b, rnd...)
	b = append(b, 0x00)                           // empty session id
	b = append(b, byte(suite>>8), byte(suite), 0) // suite, null compression
	return rt4HS(2, b)
}

func rt4CertificateMsg(ders ...[]byte) []byte {
	var list []byte
	for _, d := range ders {
		list = append(list, byte(len(d)>>16), byte(len(d)>>8), byte(len(d)))
		list = append(list, d...)
	}
	body := append([]byte{byte(len(list) >> 16), byte(len(list) >> 8), byte(len(list))}, list...)
	return rt4HS(11, body)
}

func rt4ReadClientHello(c net.Conn) bool {
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(c, hdr); err != nil {
		return false
	}
	_, err := io.ReadFull(c, make([]byte, binary.BigEndian.Uint16(hdr[3:])))
	return err == nil
}

// rt4RawTLS12 starts a raw server that answers with ServerHello(ECDHE-RSA-AES128-GCM) and a
// Certificate carrying `ders`, then does `tail`.
func rt4RawTLS12(t *testing.T, suite uint16, tail string, ders ...[]byte) *testServer {
	t.Helper()
	return startRaw(t, func(c net.Conn) {
		if !rt4ReadClientHello(c) {
			return
		}
		flight := rt4Record(22, append(rt4ServerHello12(suite), rt4CertificateMsg(ders...)...))
		switch tail {
		case "server_hello_done":
			flight = append(flight, rt4Record(22, rt4HS(14, nil))...)
		case "alert80":
			flight = append(flight, rt4Record(21, []byte{2, 80})...)
		case "alert40":
			flight = append(flight, rt4Record(21, []byte{2, 40})...)
		}
		_, _ = c.Write(flight)
		if tail == "stall" {
			_, _ = io.Copy(io.Discard, c) // hold the connection open until the client gives up
		}
	})
}

func rt4Check(t *testing.T, srv *testServer, roots *fakeRoots) (Result, *fakeNet) {
	t.Helper()
	fn := &fakeNet{ap: srv.addrPort()}
	opts := Options{Network: fn, Roots: roots.ca.pool, Now: func() time.Time { return testNow },
		HandshakeTimeout: 1500 * time.Millisecond, Budget: 3 * time.Second}
	return Check(context.Background(), host, opts), fn
}

type fakeRoots struct{ ca *testCA }

func rt4Graded(code ErrorCode) bool {
	return code == ErrNotTLS || code == ErrNoCommonParams || code == ErrCertKeyTooSmall
}

func rt4Describe(r Result) string {
	if r.Observation != nil {
		return fmt.Sprintf("observed tls=%s key=%s/%d", r.Observation.TLSVersion, r.Observation.Cert.PublicKeyAlgorithm, r.Observation.Cert.KeySizeBits)
	}
	return fmt.Sprintf("error=%q graded=%v", r.Error, rt4Graded(r.Error))
}

// RT4-C1: TLS 1.2. crypto/tls reads the message AFTER Certificate (to look for CertificateStatus)
// before it calls verifyServerCertificate/VerifyConnection (handshake_client.go doFullHandshake).
// A server with an RSA-512/768 leaf that sends anything other than a handshake message right
// after its Certificate is never "seen", so rule 2a cannot fire.
func TestRT4_SubKiloBitLeafEscapesCertKeyTooSmallInTLS12(t *testing.T) {
	ca := newCA(t, "ecdsa256")
	roots := &fakeRoots{ca: ca}
	for _, bits := range []int{512, 768} {
		der := r4LeafWithPub(t, ca, r4SyntheticRSAPub(bits))
		for _, tail := range []string{"server_hello_done", "alert80", "alert40", "close", "stall"} {
			t.Run(fmt.Sprintf("rsa%d/%s", bits, tail), func(t *testing.T) {
				srv := rt4RawTLS12(t, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, tail, der)
				res, fn := rt4Check(t, srv, roots)
				t.Logf("RSA-%d leaf, then %-17s -> %s", bits, tail, rt4Describe(res))
				if fn.dials.Load() != 1 {
					t.Fatalf("dials=%d", fn.dials.Load())
				}
				if res.Error != ErrCertKeyTooSmall {
					t.Errorf("ATTACK WORKED: RSA-%d leaf was sent, but the result is %q, not cert_key_too_small (F weak_key)", bits, res.Error)
				}
			})
		}
	}
}

// rt4StallAfterCertConn wraps the server side of a crypto/tls TLS 1.3 server. It forwards the
// server's records until `keep` encrypted (type 23) records were sent (EncryptedExtensions,
// Certificate), then drops the rest (CertificateVerify, Finished) and stays silent, or closes.
type rt4StallAfterCertConn struct {
	net.Conn
	keep   int
	close  bool
	sent23 int
	buf    []byte
	dead   atomic.Bool
}

func (c *rt4StallAfterCertConn) Write(p []byte) (int, error) {
	if c.dead.Load() {
		return len(p), nil
	}
	c.buf = append(c.buf, p...)
	for len(c.buf) >= 5 {
		n := 5 + int(binary.BigEndian.Uint16(c.buf[3:5]))
		if len(c.buf) < n {
			break
		}
		rec := c.buf[:n]
		if rec[0] == 23 {
			if c.sent23 == c.keep {
				c.dead.Store(true)
				if c.close {
					_ = c.Conn.Close()
				}
				return len(p), nil
			}
			c.sent23++
		}
		if _, err := c.Conn.Write(rec); err != nil {
			return 0, err
		}
		c.buf = c.buf[n:]
	}
	return len(p), nil
}

// RT4-C2: TLS 1.3. VerifyConnection runs right after the Certificate message, so the leaf IS
// seen; but rule 2 (timeout) is above rule 2a, so a server that stalls after its Certificate
// gets the ungraded "timeout" instead of F. The close variant is the control (rule 2a fires).
func TestRT4_SubKiloBitLeafEscapesViaTimeoutInTLS13(t *testing.T) {
	ca := newCA(t, "ecdsa256")
	roots := &fakeRoots{ca: ca}
	der := r4LeafWithPub(t, ca, r4SyntheticRSAPub(768))
	cfg := baseServerConfig(tls.Certificate{Certificate: [][]byte{der}, PrivateKey: newKey(t, "rsa2048")})
	cfg.MinVersion = tls.VersionTLS13
	for _, mode := range []string{"close", "stall"} {
		t.Run(mode, func(t *testing.T) {
			srv := startRaw(t, func(c net.Conn) {
				w := &rt4StallAfterCertConn{Conn: c, keep: 2, close: mode == "close"}
				tc := tls.Server(w, cfg)
				_ = tc.Handshake()
				if mode == "stall" {
					_, _ = io.Copy(io.Discard, c)
				}
			})
			res, _ := rt4Check(t, srv, roots)
			t.Logf("TLS 1.3 RSA-768 leaf, %s after Certificate -> %s", mode, rt4Describe(res))
			if res.Error != ErrCertKeyTooSmall {
				t.Errorf("ATTACK WORKED: RSA-768 leaf seen in VerifyConnection, but result is %q (ungraded)", res.Error)
			}
		})
	}
}

// RT4-C3: exact 1024-bit boundary with synthetic moduli (1023, 1024, 1025 bits), TLS 1.2
// raw server sending ServerHelloDone after the certificate. 1023 must be cert_key_too_small;
// 1024/1025 are not (the server is broken: no ServerKeyExchange) and must not be called "too small".
func TestRT4_BoundaryExactBitLengths(t *testing.T) {
	ca := newCA(t, "ecdsa256")
	roots := &fakeRoots{ca: ca}
	for _, bits := range []int{1023, 1024, 1025} {
		t.Run(fmt.Sprint(bits), func(t *testing.T) {
			n := new(big.Int).Lsh(big.NewInt(1), uint(bits-1))
			n.Add(n, big.NewInt(1)) // odd, exact bit length `bits`
			der := r4LeafWithPub(t, ca, &rsa.PublicKey{N: n, E: 65537})
			srv := rt4RawTLS12(t, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, "server_hello_done", der)
			res, _ := rt4Check(t, srv, roots)
			t.Logf("RSA leaf N.BitLen()=%d -> %s", bits, rt4Describe(res))
			if bits < 1024 && res.Error != ErrCertKeyTooSmall {
				t.Errorf("ATTACK WORKED: %d-bit leaf is %q", bits, res.Error)
			}
			if bits >= 1024 && res.Error == ErrCertKeyTooSmall {
				t.Errorf("FALSE POSITIVE: %d-bit leaf reported as smaller than 1024 bits", bits)
			}
		})
	}
}

// RT4-C4: chain-order tricks. (a) leaf RSA-2048 (good) followed by an unrelated RSA-512 extra
// cert: must NOT be cert_key_too_small (only the leaf counts). (b) the RSA-512 cert sent FIRST and
// the good leaf second: crypto/tls uses certs[0], so cert_key_too_small is the honest answer.
func TestRT4_ChainOrderTricks(t *testing.T) {
	ca := newCA(t, "ecdsa256")
	roots := &fakeRoots{ca: ca}
	weak := r4LeafWithPub(t, ca, r4SyntheticRSAPub(512))
	good := ca.issue(t, certSpec{key: "rsa2048"})
	t.Run("good-leaf-then-weak-extra", func(t *testing.T) {
		cfg := baseServerConfig(tls.Certificate{Certificate: [][]byte{good.Certificate[0], weak}, PrivateKey: good.PrivateKey})
		srv := startTLS(t, cfg)
		res, _ := rt4Check(t, srv, roots)
		t.Logf("[RSA-2048 leaf, RSA-512 extra] -> %s", rt4Describe(res))
		if res.Observation == nil || res.Observation.Cert.KeySizeBits != 2048 || !res.Observation.Cert.ChainValid {
			t.Errorf("GOOD SERVER LOOKS BAD: %s", rt4Describe(res))
		}
	})
	t.Run("weak-first-then-good", func(t *testing.T) {
		cfg := baseServerConfig(tls.Certificate{Certificate: [][]byte{weak, good.Certificate[0]}, PrivateKey: good.PrivateKey})
		cfg.MaxVersion = tls.VersionTLS12
		srv := startTLS(t, cfg)
		res, _ := rt4Check(t, srv, roots)
		t.Logf("[RSA-512 first, RSA-2048 second] -> %s", rt4Describe(res))
		if res.Error != ErrCertKeyTooSmall {
			t.Errorf("ATTACK WORKED: %s", rt4Describe(res))
		}
	})
}

// RT4-C5: weak non-RSA-encoded keys crypto/tls refuses BEFORE VerifyConnection. An RSA key in an
// id-RSASSA-PSS SubjectPublicKeyInfo is not parsed as *rsa.PublicKey (Go: unknown algorithm), so
// a 768-bit RSA-PSS leaf can never reach rule 2a. Raw TLS 1.2 server, ServerHelloDone after the cert.
// The RSA-16384 case is a STRONG key above crypto/tls's 8192-bit limit (not an escape, recorded).
func TestRT4_UnparsedWeakKeyTypesEscape(t *testing.T) {
	bin, err := exec.LookPath("openssl")
	if err != nil {
		t.Skip("openssl not installed")
	}
	dir := t.TempDir()
	run := func(args ...string) {
		cmd := exec.Command(bin, args...)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("openssl %v: %v\n%s", args, err, out)
		}
	}
	run("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", "ca.key")
	run("req", "-x509", "-new", "-key", "ca.key", "-subj", "/CN=RT4 Root", "-days", "30",
		"-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign", "-out", "ca.pem")
	run("genpkey", "-algorithm", "RSA-PSS", "-pkeyopt", "rsa_keygen_bits:768", "-out", "pss.key")
	run("req", "-new", "-key", "pss.key", "-subj", "/CN="+host, "-out", "pss.csr")
	if err := os.WriteFile(filepath.Join(dir, "ext.cnf"), []byte("subjectAltName=DNS:"+host+"\nextendedKeyUsage=serverAuth\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	run("x509", "-req", "-in", "pss.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-days", "30",
		"-sha256", "-extfile", "ext.cnf", "-out", "pss.pem")
	leafPEM, _ := os.ReadFile(filepath.Join(dir, "pss.pem"))
	lb, _ := pem.Decode(leafPEM)
	pssLeaf, perr := x509.ParseCertificate(lb.Bytes)
	t.Logf("Go x509 parse of RSA-PSS-768 leaf: err=%v alg=%v pub=%T", perr, pssLeaf.PublicKeyAlgorithm, pssLeaf.PublicKey)
	ca := newCA(t, "ecdsa256")
	roots := &fakeRoots{ca: ca}

	t.Run("rsa-pss-768", func(t *testing.T) {
		srv := rt4RawTLS12(t, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, "server_hello_done", lb.Bytes)
		res, _ := rt4Check(t, srv, roots)
		t.Logf("RSA-PSS SPKI 768-bit leaf -> %s", rt4Describe(res))
		if !rt4Graded(res.Error) && res.Observation == nil {
			t.Errorf("ATTACK WORKED (malicious server only): a 768-bit RSA key in an RSASSA-PSS SPKI gets ungraded %q", res.Error)
		}
	})
	t.Run("rsa-16384-control", func(t *testing.T) {
		der := r4LeafWithPub(t, ca, r4SyntheticRSAPub(16384))
		srv := rt4RawTLS12(t, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, "server_hello_done", der)
		res, _ := rt4Check(t, srv, roots)
		t.Logf("RSA-16384 leaf (strong, above crypto/tls 8192 cap) -> %s (recorded only)", rt4Describe(res))
		if res.Error == ErrCertKeyTooSmall {
			t.Errorf("FALSE: a 16384-bit key reported as too small")
		}
	})
}

// RT4-C6: honest OpenSSL s_server with an RSA-PSS-768 certificate (TLS 1.2 and 1.3). Shows what
// a real, non-malicious server of this kind gets (no escape expected: refusal before the cert).
func TestRT4_OpenSSLRSAPSSLeaf(t *testing.T) {
	bin, err := exec.LookPath("openssl")
	if err != nil {
		t.Skip("openssl not installed")
	}
	dir := t.TempDir()
	run := func(args ...string) {
		cmd := exec.Command(bin, args...)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("openssl %v: %v\n%s", args, err, out)
		}
	}
	run("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", "ca.key")
	run("req", "-x509", "-new", "-key", "ca.key", "-subj", "/CN=RT4 Root", "-days", "30",
		"-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign", "-out", "ca.pem")
	run("genpkey", "-algorithm", "RSA-PSS", "-pkeyopt", "rsa_keygen_bits:768", "-out", "leaf.key")
	run("req", "-new", "-key", "leaf.key", "-subj", "/CN="+host, "-out", "leaf.csr")
	_ = os.WriteFile(filepath.Join(dir, "ext.cnf"), []byte("subjectAltName=DNS:"+host+"\nextendedKeyUsage=serverAuth\n"), 0o600)
	run("x509", "-req", "-in", "leaf.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-days", "30",
		"-sha256", "-extfile", "ext.cnf", "-out", "leaf.pem")
	caPEM, _ := os.ReadFile(filepath.Join(dir, "ca.pem"))
	cb, _ := pem.Decode(caPEM)
	caCert, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	anchors, err := trust.FromCerts(caCert)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{"-tls1_2", "-tls1_3"} {
		t.Run(v, func(t *testing.T) {
			ln, _ := net.Listen("tcp", "127.0.0.1:0")
			port := ln.Addr().(*net.TCPAddr).Port
			_ = ln.Close()
			cmd := exec.Command(bin, "s_server", "-accept", fmt.Sprint(port), "-cert", "leaf.pem", "-key", "leaf.key",
				v, "-cipher", "ALL:@SECLEVEL=0", "-quiet")
			cmd.Dir = dir
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
			ap := netip.MustParseAddrPort(net.JoinHostPort("127.0.0.1", fmt.Sprint(port)))
			for i := 0; i < 50; i++ {
				if c, err := net.Dial("tcp", ap.String()); err == nil {
					_ = c.Close()
					break
				}
				time.Sleep(50 * time.Millisecond)
			}
			fn := &fakeNet{ap: ap}
			res := Check(context.Background(), host, Options{Network: fn, Roots: anchors, Now: time.Now,
				HandshakeTimeout: 2 * time.Second, Budget: 4 * time.Second})
			t.Logf("OpenSSL RSA-PSS-768 leaf %s -> %s", v, rt4Describe(res))
			if !rt4Graded(res.Error) && res.Observation == nil {
				t.Errorf("ESCAPE: honest RSA-PSS-768 server %s is ungraded %q", v, res.Error)
			}
		})
	}
}

// RT4-C7 (SSRF, darwin): the new rule-2a path and the weak-intermediate verify path must not
// make the host's platform verifier fetch AIA/OCSP/CRL URLs from the certificates. Production
// anchors (embedded bundle, and /etc/ssl/cert.pem if the strict parser accepts it); a loopback
// HTTP listener counts any fetch. The roots are NOT in any pool, so verification fails.
func TestRT4_NoCertificateDrivenFetchOnNewPaths(t *testing.T) {
	var hits atomic.Int32
	lis := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		t.Logf("FETCH: %s %s", r.Method, r.URL.Path)
		w.WriteHeader(http.StatusNotFound)
	}))
	defer lis.Close()
	pools := map[string]*trust.Anchors{}
	if a, err := trust.Bundled(); err == nil {
		pools["embedded"] = a
	} else {
		t.Fatal(err)
	}
	if a, err := trust.LoadFile("/etc/ssl/cert.pem"); err == nil {
		pools["/etc/ssl/cert.pem"] = a
	} else {
		t.Logf("/etc/ssl/cert.pem not usable: %v", err)
	}
	root := newCA(t, "ecdsa256")
	urls := func(p string) (aia, ocsp, crl []string) {
		return []string{lis.URL + "/" + p + ".cer"}, []string{lis.URL + "/" + p + "-ocsp"}, []string{lis.URL + "/" + p + ".crl"}
	}
	// (a) RSA-512 leaf with AIA/OCSP/CRL, directly under the unknown root.
	aia, ocsp, crl := urls("weakleaf")
	weakTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial.Add(1)), Subject: pkix.Name{CommonName: host}, DNSNames: []string{host},
		NotBefore: testNow.Add(-24 * time.Hour), NotAfter: testNow.Add(30 * 24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IssuingCertificateURL: aia, OCSPServer: ocsp, CRLDistributionPoints: crl,
	}
	weakDER, err := x509.CreateCertificate(rand.Reader, weakTmpl, root.cert, r4SyntheticRSAPub(512), root.key)
	if err != nil {
		t.Fatal(err)
	}
	// (b) RSA-2048 leaf signed by an RSA-1024 intermediate (verify path does RSA signature checks).
	interKey := newKey(t, "rsa1024")
	aia, ocsp, crl = urls("inter")
	interTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial.Add(1)), Subject: pkix.Name{CommonName: "RT4 Inter"},
		NotBefore: testNow.Add(-24 * time.Hour), NotAfter: testNow.Add(365 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
		IssuingCertificateURL: aia, OCSPServer: ocsp, CRLDistributionPoints: crl,
	}
	interDER, err := x509.CreateCertificate(rand.Reader, interTmpl, root.cert, interKey.Public(), root.key)
	if err != nil {
		t.Fatal(err)
	}
	inter, _ := x509.ParseCertificate(interDER)
	leafKey := newKey(t, "rsa2048")
	aia, ocsp, crl = urls("leaf")
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial.Add(1)), Subject: pkix.Name{CommonName: host}, DNSNames: []string{host},
		NotBefore: testNow.Add(-24 * time.Hour), NotAfter: testNow.Add(30 * 24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IssuingCertificateURL: aia, OCSPServer: ocsp, CRLDistributionPoints: crl,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, inter, leafKey.Public(), interKey)
	if err != nil {
		t.Fatal(err)
	}
	for name, a := range pools {
		srv := rt4RawTLS12(t, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, "server_hello_done", weakDER)
		fn := &fakeNet{ap: srv.addrPort()}
		res := Check(context.Background(), host, Options{Network: fn, Roots: a, Now: func() time.Time { return testNow }})
		t.Logf("[%s] RSA-512 leaf with AIA/OCSP/CRL -> %s", name, rt4Describe(res))
		for _, withInter := range []bool{false, true} {
			chain := [][]byte{leafDER}
			if withInter {
				chain = append(chain, interDER)
			}
			srv := startTLS(t, baseServerConfig(tls.Certificate{Certificate: chain, PrivateKey: leafKey}))
			fn := &fakeNet{ap: srv.addrPort()}
			res := Check(context.Background(), host, Options{Network: fn, Roots: a, Now: func() time.Time { return testNow }})
			t.Logf("[%s] RSA-1024 intermediate sent=%v -> %s chainValid=%v", name, withInter, rt4Describe(res),
				res.Observation != nil && res.Observation.Cert.ChainValid)
		}
	}
	if n := hits.Load(); n != 0 {
		t.Errorf("ATTACK WORKED: %d certificate-driven fetch(es) to the loopback listener", n)
	}
}
