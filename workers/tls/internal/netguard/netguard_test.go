package netguard

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// planDeny is the exact denylist from docs/plans/tls-checker.md §5. If a prefix is removed
// from DefaultDenyPrefixes, TestDefaultDenyContainsPlanList fails.
var planDeny = []string{
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
	"192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15",
	"198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4", "255.255.255.255/32",
	"168.63.129.16/32",
	"::/128", "::1/128", "::ffff:0:0/96", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64", "2001::/23",
	"2001:db8::/32", "2002::/16", "fc00::/7", "fe80::/10", "fec0::/10", "ff00::/8", "fd00:ec2::254/128",
	"3fff::/20", // SEC-tls-checker-4: documentation (RFC 9637)
}

// SEC-tls-checker-4 (+TE-11, RED-5): after Unmap, IPv6 must be inside 2000::/3 (global
// unicast as allocated by IANA) before the denylist applies.
func TestSEC4_IPv6MustBeInside2000Slash3(t *testing.T) {
	cases := []struct {
		addr string
		want bool
	}{
		{"3fff::", false}, // 3fff::/20 first
		{"3fff:fff:ffff:ffff:ffff:ffff:ffff:ffff", false}, // 3fff::/20 last
		{"3fff:1000::1", true},                            // just outside 3fff::/20, still in 2000::/3
		{"::ffff:0:7f00:1", false},                        // SIIT-ish ::ffff:0:0/96, embeds 127.0.0.1
		{"::ffff:0:a9fe:a9fe", false},                     // embeds 169.254.169.254
		{"5f00::1", false},                                // SRv6 SIDs (outside 2000::/3)
		{"4000::1", false},                                // unallocated
		{"1::1", false},                                   // unallocated, below 2000::/3
		{"1fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", false},
		{"2000::1", true},                  // first /3 boundary
		{"3ffe:ffff::1", true},             // inside 2000::/3, outside every deny entry
		{"2a00:1450:4001:80b::200e", true}, // normal 2a00::/12 address
		{"4.3.2.1", true},                  // IPv4 is unaffected by the v6 rule
	}
	for _, c := range cases {
		if got := IsPublic(netip.MustParseAddr(c.addr)); got != c.want {
			t.Errorf("IsPublic(%s) = %v, want %v", c.addr, got, c.want)
		}
	}
}

func TestDefaultDenyContainsPlanList(t *testing.T) {
	have := map[netip.Prefix]bool{}
	for _, p := range DefaultDenyPrefixes() {
		have[p] = true
	}
	for _, s := range planDeny {
		if !have[netip.MustParsePrefix(s)] {
			t.Errorf("denylist missing %s", s)
		}
	}
}

func lastAddr(p netip.Prefix) netip.Addr {
	a := p.Masked().Addr()
	b := a.AsSlice()
	bits := p.Bits()
	for i := range b {
		for j := 0; j < 8; j++ {
			if i*8+j >= bits {
				b[i] |= 1 << (7 - j)
			}
		}
	}
	out, _ := netip.AddrFromSlice(b)
	return out
}

func TestEveryDenyPrefixFirstAndLastAddressIsBlocked(t *testing.T) {
	for _, s := range planDeny {
		p := netip.MustParsePrefix(s)
		first, last := p.Masked().Addr(), lastAddr(p)
		if IsPublic(first) {
			t.Errorf("%s: first address %s allowed", s, first)
		}
		if IsPublic(last) {
			t.Errorf("%s: last address %s allowed", s, last)
		}
	}
}

func TestLastAddrHelper(t *testing.T) {
	if got := lastAddr(netip.MustParsePrefix("10.0.0.0/8")); got != netip.MustParseAddr("10.255.255.255") {
		t.Fatal(got)
	}
}

func TestIsPublicTable(t *testing.T) {
	cases := []struct {
		addr string
		want bool
	}{
		// Just outside deny ranges: public.
		{"1.0.0.1", true},
		{"8.8.8.8", true},
		{"9.255.255.255", true},
		{"11.0.0.0", true},
		{"100.63.255.255", true},
		{"100.128.0.0", true},
		{"126.255.255.255", true},
		{"128.0.0.0", true},
		{"169.253.255.255", true},
		{"169.255.0.0", true},
		{"172.15.255.255", true},
		{"172.32.0.0", true},
		{"192.167.255.255", true},
		{"192.169.0.0", true},
		{"198.17.255.255", true},
		{"198.20.0.0", true},
		{"223.255.255.255", true},
		{"168.63.129.15", true},
		{"168.63.129.17", true},
		{"2606:4700:4700::1111", true},
		{"2a00:1450:4001::1", true},
		{"2001:200::1", true},
		// Deny: classic SSRF targets.
		{"127.0.0.1", false},
		{"10.1.2.3", false},
		{"169.254.169.254", false},
		{"100.100.100.200", false}, // Alibaba metadata (CGNAT range)
		{"168.63.129.16", false},   // Azure wireserver
		{"0.0.0.0", false},
		{"255.255.255.255", false},
		{"::1", false},
		{"::", false},
		{"fd00:ec2::254", false}, // AWS IMDS v6
		{"fe80::1", false},
		{"fc00::1", false},
		{"ff02::1", false},
		// Mapped / embedded v4 (unmap first, then deny).
		{"::ffff:127.0.0.1", false},
		{"::ffff:10.0.0.1", false},
		{"::ffff:169.254.169.254", false},
		{"::ffff:8.8.8.8", true},
		{"64:ff9b::7f00:1", false},     // NAT64 of 127.0.0.1
		{"64:ff9b::808:808", false},    // NAT64 of anything: denied as a whole
		{"64:ff9b:1::a00:1", false},    // local-use NAT64
		{"2002:7f00:1::1", false},      // 6to4 of 127.0.0.1
		{"2002:808:808::1", false},     // 6to4 of anything
		{"2001:0:4136:e378::1", false}, // Teredo
		{"2001:db8::1", false},
		{"::7f00:1", false}, // IPv4-compatible (deprecated) ::127.0.0.1
		{"::808:808", false},
		{"100::1", false},
	}
	for _, c := range cases {
		if got := IsPublic(netip.MustParseAddr(c.addr)); got != c.want {
			t.Errorf("IsPublic(%s) = %v, want %v", c.addr, got, c.want)
		}
	}
}

func TestIsPublicRejectsZonesAndInvalid(t *testing.T) {
	if IsPublic(netip.Addr{}) {
		t.Fatal("zero Addr allowed")
	}
	if IsPublic(netip.MustParseAddr("2606:4700::1%eth0")) {
		t.Fatal("zoned address allowed")
	}
}

func TestValidateHost(t *testing.T) {
	ok := map[string]string{
		"example.com":                    "example.com",
		"Example.COM.":                   "example.com",
		"xn--mnchen-3ya.de":              "xn--mnchen-3ya.de",
		"a-b.co":                         "a-b.co",
		"pq.e2e-fixture.eu":              "pq.e2e-fixture.eu",
		strings.Repeat("a", 63) + ".com": strings.Repeat("a", 63) + ".com",
	}
	for in, want := range ok {
		got, err := ValidateHost(in)
		if err != nil || got != want {
			t.Errorf("ValidateHost(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	bad := []string{
		"", ".", "localhost", "com", "127.0.0.1", "127.1", "0x7f.1", "2130706433", "[::1]", "::1",
		"example.com:443", "user@example.com", "example..com", ".example.com", "-a.com", "a-.com",
		"exa_mple.com", "exa mple.com", " example.com", "münchen.de", "example.com\x00", "a.b/c",
		strings.Repeat("a", 64) + ".com", "x.internal", "printer.local", "a.localhost", "a.test",
		"a.invalid", "a.example", "x.onion", "1.0.0.127.in-addr.arpa", "r.lan", "n.home", "i.corp",
		"w.intranet", strings.Repeat("a.", 127) + "com",
	}
	for _, in := range bad {
		if got, err := ValidateHost(in); !errors.Is(err, ErrInvalidHost) {
			t.Errorf("ValidateHost(%q) = %q, %v; want ErrInvalidHost", in, got, err)
		}
	}
}

func TestParseCIDRs(t *testing.T) {
	ps, err := ParseCIDRs(" 10.1.0.0/16, 2001:db8::/32 ,")
	if err != nil || len(ps) != 2 {
		t.Fatalf("ParseCIDRs = %v, %v", ps, err)
	}
	if ps, err := ParseCIDRs(""); err != nil || ps != nil {
		t.Fatalf("empty: %v %v", ps, err)
	}
	if _, err := ParseCIDRs("10.0.0.0/8,not-a-cidr"); err == nil {
		t.Fatal("want error")
	}
}

// fakeResolver returns successive answers and counts calls.
type fakeResolver struct {
	answers [][]netip.Addr
	err     error
	block   bool
	calls   atomic.Int32
	names   []string
}

func (f *fakeResolver) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	n := int(f.calls.Add(1)) - 1
	f.names = append(f.names, network+" "+host)
	if f.block {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	if f.err != nil {
		return nil, f.err
	}
	if n >= len(f.answers) {
		n = len(f.answers) - 1
	}
	return f.answers[n], nil
}

func addrs(ss ...string) []netip.Addr {
	out := make([]netip.Addr, len(ss))
	for i, s := range ss {
		out[i] = netip.MustParseAddr(s)
	}
	return out
}

func TestResolvePinsFirstPublicAddressAndUsesRootedName(t *testing.T) {
	r := &fakeResolver{answers: [][]netip.Addr{addrs("93.184.216.34", "2606:2800:220:1::1")}}
	g := New(Config{Resolver: r})
	ap, err := g.Resolve(context.Background(), "Example.com")
	if err != nil {
		t.Fatal(err)
	}
	if ap != netip.MustParseAddrPort("93.184.216.34:443") {
		t.Fatalf("pinned %s", ap)
	}
	if r.names[0] != "ip example.com." {
		t.Fatalf("resolver got %q; want rooted name (no search domains)", r.names[0])
	}
}

func TestResolveUnmapsPinnedAddress(t *testing.T) {
	g := New(Config{Resolver: &fakeResolver{answers: [][]netip.Addr{addrs("::ffff:8.8.8.8")}}})
	ap, err := g.Resolve(context.Background(), "example.com")
	if err != nil || ap.Addr() != netip.MustParseAddr("8.8.8.8") {
		t.Fatalf("got %s, %v", ap, err)
	}
}

func TestResolveFailsClosed(t *testing.T) {
	many := make([]string, MaxAddrs+1)
	for i := range many {
		many[i] = netip.AddrFrom4([4]byte{93, 184, 216, byte(i + 1)}).String()
	}
	cases := []struct {
		name string
		r    *fakeResolver
		want error
	}{
		{"mixed public and private", &fakeResolver{answers: [][]netip.Addr{addrs("93.184.216.34", "10.0.0.1")}}, ErrForbiddenAddress},
		{"private last", &fakeResolver{answers: [][]netip.Addr{addrs("2606:2800:220:1::1", "93.184.216.34", "::ffff:127.0.0.1")}}, ErrForbiddenAddress},
		{"metadata only", &fakeResolver{answers: [][]netip.Addr{addrs("169.254.169.254")}}, ErrForbiddenAddress},
		{"too many answers", &fakeResolver{answers: [][]netip.Addr{addrs(many...)}}, ErrDNS},
		{"no answers", &fakeResolver{answers: [][]netip.Addr{nil}}, ErrDNS},
		{"resolver error", &fakeResolver{err: errors.New("nxdomain")}, ErrDNS},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := New(Config{Resolver: c.r}).Resolve(context.Background(), "example.com")
			if !errors.Is(err, c.want) {
				t.Fatalf("err = %v, want %v", err, c.want)
			}
		})
	}
}

func TestResolveAcceptsExactlyMaxAddrs(t *testing.T) {
	ss := make([]string, MaxAddrs)
	for i := range ss {
		ss[i] = netip.AddrFrom4([4]byte{93, 184, 216, byte(i + 1)}).String()
	}
	if _, err := New(Config{Resolver: &fakeResolver{answers: [][]netip.Addr{addrs(ss...)}}}).Resolve(context.Background(), "example.com"); err != nil {
		t.Fatal(err)
	}
}

func TestResolveTimeout(t *testing.T) {
	r := &fakeResolver{block: true}
	g := New(Config{Resolver: r, DNSTimeout: 30 * time.Millisecond})
	start := time.Now()
	_, err := g.Resolve(context.Background(), "example.com")
	if !errors.Is(err, ErrDNS) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v", err)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("DNS timeout not applied")
	}
}

func TestResolveInvalidHostNeverQueriesDNS(t *testing.T) {
	r := &fakeResolver{answers: [][]netip.Addr{addrs("93.184.216.34")}}
	for _, h := range []string{"localhost", "127.0.0.1", "x.internal", "[::1]"} {
		if _, err := New(Config{Resolver: r}).Resolve(context.Background(), h); !errors.Is(err, ErrInvalidHost) {
			t.Fatalf("%s: %v", h, err)
		}
	}
	if r.calls.Load() != 0 {
		t.Fatal("resolver was called for an invalid host")
	}
}

func TestExtraDenyAddsButCannotRemove(t *testing.T) {
	g := New(Config{
		Resolver:  &fakeResolver{answers: [][]netip.Addr{addrs("93.184.216.34")}},
		ExtraDeny: []netip.Prefix{netip.MustParsePrefix("93.184.216.0/24")},
	})
	if _, err := g.Resolve(context.Background(), "example.com"); !errors.Is(err, ErrForbiddenAddress) {
		t.Fatalf("extra deny CIDR ignored: %v", err)
	}
	if g.Allowed(netip.MustParseAddr("127.0.0.1")) || g.Allowed(netip.MustParseAddr("::ffff:10.0.0.1")) {
		t.Fatal("defaults lost when ExtraDeny is set")
	}
	if !g.Allowed(netip.MustParseAddr("8.8.8.8")) {
		t.Fatal("8.8.8.8 should be allowed")
	}
}

// Rebinding: the resolver answers public first, private on any later lookup. The guard
// resolves exactly once and the dial goes to the pinned public address.
func TestRebindingDialGoesToPinnedAddress(t *testing.T) {
	r := &fakeResolver{answers: [][]netip.Addr{addrs("93.184.216.34"), addrs("169.254.169.254")}}
	var dialed []string
	g := New(Config{Resolver: r})
	g.dial = func(_ context.Context, d *net.Dialer, network, address string) (net.Conn, error) {
		dialed = append(dialed, address)
		if d.Control == nil {
			t.Fatal("dialer has no Control hook")
		}
		c1, c2 := net.Pipe()
		_ = c2.Close()
		return c1, nil
	}
	ap, err := g.Resolve(context.Background(), "example.com")
	if err != nil {
		t.Fatal(err)
	}
	conn, err := g.Dial(context.Background(), ap)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	if r.calls.Load() != 1 {
		t.Fatalf("resolver called %d times, want 1", r.calls.Load())
	}
	if len(dialed) != 1 || dialed[0] != "93.184.216.34:443" {
		t.Fatalf("dialed %v", dialed)
	}
}

func TestDialRejectsForbiddenOrWrongPortBeforeConnecting(t *testing.T) {
	g := New(Config{Resolver: &fakeResolver{}})
	called := false
	g.dial = func(context.Context, *net.Dialer, string, string) (net.Conn, error) {
		called = true
		return nil, errors.New("should not dial")
	}
	for _, ap := range []string{"127.0.0.1:443", "[::1]:443", "10.0.0.1:443", "[::ffff:169.254.169.254]:443", "93.184.216.34:22", "93.184.216.34:80"} {
		if _, err := g.Dial(context.Background(), netip.MustParseAddrPort(ap)); !errors.Is(err, ErrForbiddenAddress) {
			t.Errorf("%s: err = %v", ap, err)
		}
	}
	if called {
		t.Fatal("dial attempted for a forbidden address")
	}
}

// Dialer.Control must reject a private address even if the pre-dial check and the
// resolver are bypassed entirely. A real loopback listener must see zero connections.
func TestControlRejectsPrivateAddressWhenResolverBypassed(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var accepted atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			_ = c.Close()
		}
	}()
	g := New(Config{Resolver: &fakeResolver{}})
	_, err = g.dialPinned(context.Background(), netip.MustParseAddrPort(ln.Addr().String()))
	if !errors.Is(err, ErrForbiddenAddress) {
		t.Fatalf("err = %v, want ErrForbiddenAddress", err)
	}
	time.Sleep(50 * time.Millisecond)
	if accepted.Load() != 0 {
		t.Fatal("connection reached the private listener")
	}
}

func TestControl(t *testing.T) {
	g := New(Config{Resolver: &fakeResolver{}})
	if err := g.control("tcp4", "93.184.216.34:443", nil); err != nil {
		t.Fatalf("public:443 rejected: %v", err)
	}
	for _, a := range []string{"127.0.0.1:443", "[fe80::1]:443", "93.184.216.34:8443", "garbage"} {
		if err := g.control("tcp", a, nil); !errors.Is(err, ErrForbiddenAddress) {
			t.Errorf("control(%s) = %v", a, err)
		}
	}
}

func TestDialUsesConnectTimeout(t *testing.T) {
	g := New(Config{Resolver: &fakeResolver{}, ConnectTimeout: 1234 * time.Millisecond})
	var got time.Duration
	g.dial = func(_ context.Context, d *net.Dialer, _, _ string) (net.Conn, error) {
		got = d.Timeout
		return nil, errors.New("x")
	}
	_, _ = g.Dial(context.Background(), netip.MustParseAddrPort("93.184.216.34:443"))
	if got != 1234*time.Millisecond {
		t.Fatalf("timeout = %v", got)
	}
}

func TestNewDefaults(t *testing.T) {
	g := New(Config{Resolver: &fakeResolver{}})
	if g.dnsTimeout != DefaultDNSTimeout || g.connectTimeout != DefaultConnectTimeout {
		t.Fatal("defaults not applied")
	}
}

func TestNewDNSResolver(t *testing.T) {
	for _, bad := range []string{"", "dns.google:53", "1.1.1.1", "1.1.1.1:0", "[::1]"} {
		if _, err := NewDNSResolver(bad); err == nil {
			t.Errorf("NewDNSResolver(%q) accepted", bad)
		}
	}
	// The resolver only ever dials the configured server, whatever address the stdlib asks for.
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	r, err := NewDNSResolver(pc.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	if !r.PreferGo {
		t.Fatal("must use the Go resolver (no cgo/system resolver)")
	}
	c, err := r.Dial(context.Background(), "udp", "10.0.0.53:53")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if c.RemoteAddr().String() != pc.LocalAddr().String() {
		t.Fatalf("dialed %s, want %s", c.RemoteAddr(), pc.LocalAddr())
	}
}
