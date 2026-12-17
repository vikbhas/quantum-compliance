//go:build qr_e2e

package netguard

import (
	"context"
	"net/netip"
	"testing"
)

func TestE2EMapHostOnlyFixtureHostsAndLoopback(t *testing.T) {
	lo := netip.MustParseAddrPort("127.0.0.1:18443")
	if err := E2EMapHost("evil.com", lo); err == nil {
		t.Fatal("non-fixture host accepted")
	}
	if err := E2EMapHost("pq.e2e-fixture.eu", netip.MustParseAddrPort("10.0.0.1:443")); err == nil {
		t.Fatal("non-loopback target accepted")
	}
	if err := E2EMapHost("pq.e2e-fixture.eu", lo); err != nil {
		t.Fatal(err)
	}
	g := New(Config{Resolver: &fakeResolver{}})
	ap, err := g.Resolve(context.Background(), "pq.e2e-fixture.eu")
	if err != nil || ap != lo {
		t.Fatalf("got %s %v", ap, err)
	}
	if !g.permitted(lo) || g.permitted(netip.MustParseAddrPort("127.0.0.1:22")) {
		t.Fatal("seam must permit exactly the mapped endpoint")
	}
}
