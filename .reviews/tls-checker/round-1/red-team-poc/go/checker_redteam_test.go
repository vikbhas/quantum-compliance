package checker

// Red-team PoC, tls-checker round 1 (compiled in via go test -overlay; see run-go-poc.sh).
// Uses the package's own loopback fakeNet/startRaw/startTLS helpers.

import (
	"context"
	"crypto/tls"
	"net"
	"testing"
	"time"
)

// RT-10: worker exhaustion by a target that trickles one byte per 300 ms forever.
// The handshake deadline is absolute, so the check must end within ~HandshakeTimeout.
func TestRedTeam_TrickleServerBoundedByHandshakeDeadline(t *testing.T) {
	srv := startRaw(t, func(c net.Conn) {
		// A plausible TLS record header, then a trickle that never completes the record.
		_, _ = c.Write([]byte{0x16, 0x03, 0x03, 0x40, 0x00})
		for i := 0; i < 40; i++ {
			if _, err := c.Write([]byte{0x02}); err != nil {
				return
			}
			time.Sleep(300 * time.Millisecond)
		}
	})
	start := time.Now()
	res := Check(context.Background(), "slow.poc-attacker.eu", Options{Network: &fakeNet{ap: srv.addrPort()}})
	took := time.Since(start)
	if took > DefaultHandshakeTimeout+time.Second {
		t.Errorf("ATTACK WORKED: trickle held the worker for %s (> handshake budget)", took)
	}
	if res.Error != ErrTimeout {
		t.Errorf("want timeout, got %+v", res)
	}
	t.Logf("trickle target released after %s, result %q", took.Round(time.Millisecond), res.Error)
}

// RT-11: cert-chain bomb just under the 256 KiB cap: a leaf followed by ~1000 junk
// "intermediates" (copies of the CA). Measures that verification stays cheap and bounded.
func TestRedTeam_ManyIntermediatesUnderCapStayCheap(t *testing.T) {
	ca := newCA(t, "ecdsa256")
	leaf := ca.issue(t, certSpec{dnsNames: []string{"bomb.poc-attacker.eu"}})
	chain := [][]byte{leaf.Certificate[0]}
	for total := len(leaf.Certificate[0]); total < 230<<10; total += len(ca.cert.Raw) {
		chain = append(chain, ca.cert.Raw)
	}
	leaf.Certificate = chain
	srv := startTLS(t, &tls.Config{Certificates: []tls.Certificate{leaf}, MinVersion: tls.VersionTLS12})
	start := time.Now()
	res := Check(context.Background(), "bomb.poc-attacker.eu", Options{Network: &fakeNet{ap: srv.addrPort()}, Roots: ca.pool})
	took := time.Since(start)
	t.Logf("chain of %d certs: %s, error=%q", len(chain), took.Round(time.Millisecond), res.Error)
	if took > 3*time.Second {
		t.Errorf("ATTACK WORKED: %d-cert chain cost %s of worker time", len(chain), took)
	}
}
