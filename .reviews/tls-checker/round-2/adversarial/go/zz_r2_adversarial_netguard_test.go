package netguard

// Round-2 adversarial netguard tests (test-engineer). Run via -overlay (see test-engineer.md).

import (
	"context"
	"errors"
	"net/netip"
	"testing"
)

func TestR2Adv_IPv6AllowlistBoundaries(t *testing.T) {
	deny := []string{
		"1fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", // last addr below 2000::/3
		"4000::",                                  // first addr above 2000::/3
		"3fff::", "3fff:fff:ffff:ffff:ffff:ffff:ffff:ffff", // 3fff::/20 first/last
		"::ffff:0:7f00:1", "::ffff:0:a9fe:a9fe", // SIIT
		"::127.0.0.1", "::169.254.169.254", // IPv4-compatible
		"64:ff9b::a9fe:a9fe", "64:ff9b:1::a00:1", // NAT64 to metadata / RFC1918
		"2002:a9fe:a9fe::1", "2002:7f00:1::1", // 6to4 embedding metadata / loopback
		"2001:0:4136:e378:8000:63bf:3fff:fdd2", // Teredo
		"2001:db8::1", "2001:10::1", "2001:20::1", // doc, ORCHID, ORCHIDv2 (inside 2001::/23)
		"fd00:ec2::254", "fd00::1", "fe80::1", "fec0::1", "ff02::1", "::", "::1",
		"::ffff:127.0.0.1", "::ffff:10.0.0.1", "::ffff:169.254.169.254", "::ffff:0.0.0.0",
		"5f00::1", "e000::1", "8000::1",
	}
	allow := []string{
		"2000::1", "2001:200::1", "2001:4860:4860::8888", "2a00:1450:4001:82a::200e", "3ffe::1", "3fff:1000::1",
		"::ffff:8.8.8.8", "1.1.1.1", "100.63.255.255", "100.128.0.0", "198.17.255.255", "198.20.0.0",
		"172.15.255.255", "172.32.0.0", "192.169.0.0", "169.253.255.255", "169.255.0.0", "223.255.255.255",
	}
	for _, s := range deny {
		if IsPublic(netip.MustParseAddr(s)) {
			t.Errorf("%s classed public", s)
		}
	}
	for _, s := range allow {
		if !IsPublic(netip.MustParseAddr(s)) {
			t.Errorf("%s classed non-public", s)
		}
	}
	// IPv4 cloud metadata endpoints beyond 169.254/16
	for _, s := range []string{"100.100.100.200" /*Alibaba*/, "192.0.0.192" /*OCI*/, "168.63.129.16" /*Azure*/, "169.254.170.2" /*ECS*/} {
		if IsPublic(netip.MustParseAddr(s)) {
			t.Errorf("metadata %s classed public", s)
		}
	}
	// Zone-scoped global address must not pass.
	if IsPublic(netip.MustParseAddr("2001:4860::1%eth0")) {
		t.Error("zoned address classed public")
	}
}

type staticResolver []netip.Addr

func (s staticResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return s, nil
}

// Mixed answers: one SIIT / 3fff address hidden among public answers fails the whole check.
func TestR2Adv_MixedAnswersWithNewDenyClasses(t *testing.T) {
	for _, bad := range []string{"::ffff:0:a9fe:a9fe", "3fff::1", "5f00::1", "::169.254.169.254"} {
		g := New(Config{Resolver: staticResolver{
			netip.MustParseAddr("2a00:1450:4001:82a::200e"), netip.MustParseAddr(bad), netip.MustParseAddr("8.8.8.8"),
		}})
		if _, err := g.Resolve(context.Background(), "example.com"); !errors.Is(err, ErrForbiddenAddress) {
			t.Errorf("%s hidden in answers: err=%v", bad, err)
		}
	}
	// Exactly 16 answers OK, 17 fails closed.
	var a16 staticResolver
	for i := 0; i < 17; i++ {
		a16 = append(a16, netip.AddrFrom4([4]byte{8, 8, 8, byte(i + 1)}))
	}
	if _, err := New(Config{Resolver: a16[:16]}).Resolve(context.Background(), "example.com"); err != nil {
		t.Errorf("16 answers: %v", err)
	}
	if _, err := New(Config{Resolver: a16}).Resolve(context.Background(), "example.com"); !errors.Is(err, ErrDNS) {
		t.Errorf("17 answers: %v", err)
	}
}

// Dial refuses everything outside the policy even when called directly (resolver bypassed).
func TestR2Adv_DialRefusesNewDenyClassesAndPorts(t *testing.T) {
	g := New(Config{})
	for _, s := range []string{"[::ffff:0:7f00:1]:443", "[3fff::1]:443", "[5f00::1]:443", "[2001:4860::1]:80", "8.8.8.8:8443"} {
		if _, err := g.Dial(context.Background(), netip.MustParseAddrPort(s)); !errors.Is(err, ErrForbiddenAddress) {
			t.Errorf("%s: %v", s, err)
		}
		if err := g.control("tcp6", s, nil); !errors.Is(err, ErrForbiddenAddress) {
			t.Errorf("control %s: %v", s, err)
		}
	}
}

// Extra deny CIDRs can only add; a /0 "allow-all"-looking value denies everything.
func TestR2Adv_ExtraDenyOnlyAdds(t *testing.T) {
	p, err := ParseCIDRs(" 8.8.8.0/24 , ::/0 ")
	if err != nil {
		t.Fatal(err)
	}
	g := New(Config{ExtraDeny: p})
	for _, s := range []string{"8.8.8.8", "2a00:1450::1", "127.0.0.1"} {
		if g.Allowed(netip.MustParseAddr(s)) {
			t.Errorf("%s allowed", s)
		}
	}
	if !g.Allowed(netip.MustParseAddr("1.1.1.1")) {
		t.Error("1.1.1.1 denied")
	}
}

func TestR2Adv_ValidateHostEdges(t *testing.T) {
	long := ""
	for i := 0; i < 4; i++ {
		long += string(make63('a')) + "."
	}
	long = long[:253-4] + ".com" // exactly 253
	if len(long) != 253 {
		t.Fatalf("len %d", len(long))
	}
	ok := []string{long, long + ".", "XN--BCHER-KVA.DE", "a.co", "1.2.3.example.de", "0x7f.de"}
	bad := []string{long + "a", "", ".", "..", "a..b.com", "a.b.com..", "bücher.de", "a_b.com", "-a.com", "a-.com",
		"127.0.0.1", "127.1", "0x7f.1", "2130706433", "a.123", "localhost", "x.localhost", "x.internal", "x.onion",
		"x.ARPA", "x.home.", "[::1]", "a.com:443", "a.com/", "user@a.com", "a.com\x00.evil", "a.com ", " a.com"}
	for _, h := range ok {
		if _, err := ValidateHost(h); err != nil {
			t.Errorf("rejected %q", h)
		}
	}
	for _, h := range bad {
		if _, err := ValidateHost(h); err == nil {
			t.Errorf("accepted %q", h)
		}
	}
}

func make63(c byte) []byte {
	b := make([]byte, 62)
	for i := range b {
		b[i] = c
	}
	return b
}
