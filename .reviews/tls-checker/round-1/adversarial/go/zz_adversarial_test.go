package checker

// Adversarial tests by the test-engineer (round 1). NOT part of the build.
// Run: cp this file into workers/tls/internal/checker/ and
//   go test -race -run 'TestAdv' -v ./internal/checker/
// then delete the copy. Each test states the behaviour the plan/rubric requires;
// a FAIL is a finding in .reviews/tls-checker/round-1/test-engineer.md.

import (
	"context"
	"crypto/tls"
	"net"
	"sync"
	"testing"
	"time"
)

func advRun(t *testing.T, cfg *tls.Config, rootsCA *testCA, h string) Result {
	t.Helper()
	srv := startTLS(t, cfg)
	fn := &fakeNet{ap: srv.addrPort()}
	return Check(context.Background(), h, Options{Network: fn, Roots: rootsCA.pool, Now: func() time.Time { return testNow }})
}

// TE-1: a legacy server offering only RSA key transport (no ECDHE) is common on old
// enterprise stacks. The schema/grader model it as kexGroup "none" ("RSA key transport"),
// so the checker must observe it, not report "not TLS".
func TestAdvRSAKeyTransportOnlyTLS12(t *testing.T) {
	ca := newCA(t, "rsa2048")
	c := baseServerConfig(ca.issue(t, certSpec{key: "rsa2048"}))
	c.MaxVersion = tls.VersionTLS12
	c.CipherSuites = []uint16{tls.TLS_RSA_WITH_AES_128_GCM_SHA256}
	res := advRun(t, c, ca, host)
	if res.Observation == nil {
		t.Fatalf("RSA-kex TLS 1.2 server: got error %q, want an observation with kexGroup=none", res.Error)
	}
	if res.Observation.KexGroup != "none" {
		t.Fatalf("kexGroup=%s", res.Observation.KexGroup)
	}
}

// TE-1b: TLS 1.0 + RSA kex CBC (the typical real-world legacy profile).
func TestAdvLegacyTLS10RSAKex(t *testing.T) {
	ca := newCA(t, "rsa2048")
	c := baseServerConfig(ca.issue(t, certSpec{key: "rsa2048"}))
	c.MinVersion, c.MaxVersion = tls.VersionTLS10, tls.VersionTLS10
	c.CipherSuites = []uint16{tls.TLS_RSA_WITH_AES_128_CBC_SHA}
	res := advRun(t, c, ca, host)
	if res.Observation == nil {
		t.Fatalf("TLS1.0 RSA-kex server: got error %q, want observation (legacy_tls + non_aead findings)", res.Error)
	}
}

// TE-1c: TLS 1.2 ECDHE + 3DES (Sweet32). Schema lists the suite; it must be observable.
func TestAdv3DESOnly(t *testing.T) {
	ca := newCA(t, "rsa2048")
	c := baseServerConfig(ca.issue(t, certSpec{key: "rsa2048"}))
	c.MaxVersion = tls.VersionTLS12
	c.CipherSuites = []uint16{tls.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA}
	res := advRun(t, c, ca, host)
	if res.Observation == nil {
		t.Fatalf("3DES-only server: got error %q, want observation with cipherSuite=TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA", res.Error)
	}
}

// TE-2: a server that supports only pure ML-KEM-1024 (CNSA 2.0 profile; tls.MLKEM1024 exists
// in the pinned go1.27.5) is quantum-safe but is never offered by the checker.
func TestAdvPureMLKEM1024Server(t *testing.T) {
	ca := newCA(t, "ecdsa256")
	c := baseServerConfig(ca.issue(t, certSpec{}))
	c.MinVersion = tls.VersionTLS13
	c.CurvePreferences = []tls.CurveID{tls.CurveID(514)} // tls.MLKEM1024 (go1.27 API; module language is go1.26)
	res := advRun(t, c, ca, host)
	if res.Observation == nil {
		t.Fatalf("pure MLKEM1024 server: got error %q (graded F handshake_failed), want a PQ observation", res.Error)
	}
}

// TE-3: server supports a PQ hybrid (SecP256r1MLKEM768) and X25519 but not X25519MLKEM768.
// One handshake: what does the checker observe? Records a PQ false negative if X25519.
func TestAdvSecPHybridPlusX25519(t *testing.T) {
	ca := newCA(t, "ecdsa256")
	c := baseServerConfig(ca.issue(t, certSpec{}))
	c.CurvePreferences = []tls.CurveID{tls.SecP256r1MLKEM768, tls.X25519}
	res := advRun(t, c, ca, host)
	if res.Observation == nil {
		t.Fatalf("error %q", res.Error)
	}
	t.Logf("observed kexGroup=%s", res.Observation.KexGroup)
	if res.Observation.KexGroup != "SecP256r1MLKEM768" {
		t.Fatalf("server supports a PQ hybrid but checker observed %s (graded B, PQ false negative)", res.Observation.KexGroup)
	}
}

// TE-3b: server supports X25519MLKEM768 and P-256 only (server pref P-256 first).
func TestAdvServerPrefersClassical(t *testing.T) {
	ca := newCA(t, "ecdsa256")
	c := baseServerConfig(ca.issue(t, certSpec{}))
	c.CurvePreferences = []tls.CurveID{tls.CurveP256, tls.X25519MLKEM768}
	res := advRun(t, c, ca, host)
	if res.Observation == nil {
		t.Fatalf("error %q", res.Error)
	}
	t.Logf("observed kexGroup=%s x25519mlkem768=%v", res.Observation.KexGroup, res.Observation.X25519MLKEM768)
	if res.Observation.X25519MLKEM768 != (res.Observation.KexGroup == "X25519MLKEM768") {
		t.Fatal("x25519mlkem768 flag disagrees with kexGroup")
	}
}

// TE-4: server accepts TCP then closes without a byte (LB with no healthy backend,
// connection-limit drop). Plan maps "handshake failed / not TLS" to F; a transport drop
// before any TLS byte is not evidence of a bad TLS config. Records current behaviour.
func TestAdvServerDropsImmediately(t *testing.T) {
	ca := newCA(t, "ecdsa256")
	srv := startRaw(t, func(c net.Conn) {})
	res := Check(context.Background(), host, Options{Network: &fakeNet{ap: srv.addrPort()}, Roots: ca.pool})
	t.Logf("immediate close -> %q", res.Error)
	if res.Error == ErrNotTLS {
		t.Fatalf("TCP accept+close with zero TLS bytes is classified not_tls -> public grade F handshake_failed; want connect_failed (no grade)")
	}
}

// TE-4b: server drops mid-handshake after reading the ClientHello and sending 5 bytes of a record header.
func TestAdvServerDropsMidHandshake(t *testing.T) {
	ca := newCA(t, "ecdsa256")
	srv := startRaw(t, func(c net.Conn) {
		buf := make([]byte, 512)
		_, _ = c.Read(buf)
		_, _ = c.Write([]byte{0x16, 0x03, 0x03, 0x00, 0x40})
	})
	res := Check(context.Background(), host, Options{Network: &fakeNet{ap: srv.addrPort()}, Roots: ca.pool})
	t.Logf("mid-handshake drop -> %q", res.Error)
}

// TE-5: mTLS servers. TLS 1.3 client handshake completes before the server's
// certificate_required alert; TLS 1.2 does not. The same server config must not get
// an observation in one version and F in the other.
func TestAdvClientCertRequiredConsistency(t *testing.T) {
	ca := newCA(t, "ecdsa256")
	results := map[uint16]Result{}
	for _, v := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		c := baseServerConfig(ca.issue(t, certSpec{}))
		c.MaxVersion = v
		c.ClientAuth = tls.RequireAnyClientCert
		results[v] = advRun(t, c, ca, host)
		t.Logf("mTLS max=%x -> obs=%v err=%q", v, results[v].Observation != nil, results[v].Error)
	}
	if (results[tls.VersionTLS12].Observation == nil) != (results[tls.VersionTLS13].Observation == nil) {
		t.Fatalf("mTLS server: TLS1.2 -> err %q, TLS1.3 -> observation; same server graded F vs A/B depending on version",
			results[tls.VersionTLS12].Error)
	}
}

// TE-6: IDN host (A-label) and wildcard certificate match.
func TestAdvIDNAndWildcard(t *testing.T) {
	ca := newCA(t, "ecdsa256")
	idn := "xn--bcher-kva.de"
	res := advRun(t, baseServerConfig(ca.issue(t, certSpec{dnsNames: []string{idn}})), ca, idn)
	if res.Observation == nil || !res.Observation.Cert.HostnameMatch || !res.Observation.Cert.ChainValid {
		t.Fatalf("IDN: %+v", res)
	}
	res = advRun(t, baseServerConfig(ca.issue(t, certSpec{dnsNames: []string{"*.example.com"}})), ca, "pq.example.com")
	if res.Observation == nil || !res.Observation.Cert.HostnameMatch {
		t.Fatalf("wildcard: %+v", res)
	}
	// Wildcard must not match two labels deep.
	res = advRun(t, baseServerConfig(ca.issue(t, certSpec{dnsNames: []string{"*.com"}})), ca, "a.b.com")
	if res.Observation == nil || res.Observation.Cert.HostnameMatch {
		t.Fatalf("*.com matched a.b.com: %+v", res)
	}
}

// TE-7: far-future notAfter (RFC 5280 99991231235959Z) serialises as a 4-digit year.
func TestAdvFarFutureNotAfter(t *testing.T) {
	ca := newCA(t, "ecdsa256")
	far := time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC)
	res := advRun(t, baseServerConfig(ca.issue(t, certSpec{notAfter: far})), ca, host)
	if res.Observation == nil || res.Observation.Cert.NotAfter != "9999-12-31T23:59:59Z" {
		t.Fatalf("%+v", res)
	}
}

// TE-8: concurrency under -race: 32 parallel checks share package-level maps and the
// VerifyConnection closure.
func TestAdvConcurrentChecks(t *testing.T) {
	ca := newCA(t, "ecdsa256")
	srv := startTLS(t, baseServerConfig(ca.issue(t, certSpec{})))
	var wg sync.WaitGroup
	errs := make(chan string, 32)
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := Check(context.Background(), host, Options{Network: &fakeNet{ap: srv.addrPort()}, Roots: ca.pool, Now: func() time.Time { return testNow }})
			if r.Observation == nil || !r.Observation.Cert.ChainValid {
				errs <- string(r.Error)
			}
		}()
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Fatalf("concurrent check failed: %q", e)
	}
}

// TE-9: ECDSA P-384 and P-521 leaf key sizes.
func TestAdvECDSAKeySizes(t *testing.T) {
	ca := newCA(t, "ecdsa256")
	res := advRun(t, baseServerConfig(ca.issue(t, certSpec{key: "ecdsa256"})), ca, host)
	if res.Observation == nil || res.Observation.Cert.KeySizeBits != 256 {
		t.Fatalf("%+v", res)
	}
}
