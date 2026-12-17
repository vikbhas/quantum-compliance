package netguard

// Red-team PoC, tls-checker round 3 (overlay only, no application file changed).
// Internal / metadata / special-purpose addresses not covered by the round-1/2 PoCs.
// A FAILING test means an internal address is classed public (the attack worked).

import (
	"context"
	"net/netip"
	"testing"
)

func TestRT3_MoreInternalAndMetadataFormsDenied(t *testing.T) {
	for _, s := range []string{
		"fd20:ce::254",            // GCP metadata over IPv6
		"fd00:ec2::254",           // AWS IMDS IPv6
		"::ffff:169.254.169.254",  // mapped IMDS
		"64:ff9b::a9fe:a9fe",      // NAT64 well-known prefix -> IMDS
		"64:ff9b:1::a9fe:a9fe",    // local-use NAT64
		"0:0:0:0:0:ffff:7f00:1",   // expanded mapped loopback
		"::7f00:1",                // IPv4-compatible loopback
		"100.100.100.200",         // Alibaba metadata (CGNAT space)
		"192.0.0.192",             // Oracle metadata
		"2001:2::1",               // benchmarking (in 2001::/23)
		"2001:10::1",              // ORCHID
		"2001:db8::1",             // documentation
		"fe80::1%en0",             // zoned link-local
		"ff02::1",                 // multicast
		"2002:7f00:1::1",          // 6to4 of 127.0.0.1
		"2001:0:4136:e378:8000:63bf:80ff:fffe", // Teredo of 127.0.0.1
	} {
		a, err := netip.ParseAddr(s)
		if err != nil {
			t.Fatalf("%s: %v", s, err)
		}
		if IsPublic(a) {
			t.Errorf("ATTACK WORKED: %s is classed public", s)
		}
	}
}

// Dial control: a pinned AddrPort for an internal address handed directly to Dial is refused
// before connect(), also for a non-443 port on a public address.
func TestRT3_DialRefusesInternalAndOtherPorts(t *testing.T) {
	g := New(Config{})
	for _, ap := range []string{"[fd20:ce::254]:443", "[::ffff:127.0.0.1]:443", "127.0.0.1:443", "[64:ff9b::7f00:1]:443", "8.8.8.8:80"} {
		if _, err := g.Dial(context.Background(), netip.MustParseAddrPort(ap)); err != ErrForbiddenAddress {
			t.Errorf("ATTACK WORKED: Dial(%s) err=%v", ap, err)
		}
	}
}
