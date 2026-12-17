// Package netguard is the SSRF defence for the TLS worker (docs/plans/tls-checker.md §5).
//
// It validates the hostname, resolves it exactly once through a configured public
// resolver, requires EVERY answer to be a public unicast address, pins the first one and
// dials it on port 443 with a Dialer.Control hook that re-checks the real socket address.
// There is no runtime switch that disables any of this; the only test seam lives in
// netguard_e2e.go behind the qr_e2e build tag and is absent from production binaries.
package netguard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"syscall"
	"time"
)

const (
	// Port is the only port the free checker ever connects to.
	Port = 443
	// MaxAddrs is the most DNS answers accepted; more fails the check (fail closed).
	MaxAddrs = 16
	// DefaultDNSTimeout and DefaultConnectTimeout are the per-phase budgets from the plan.
	DefaultDNSTimeout     = 3 * time.Second
	DefaultConnectTimeout = 4 * time.Second
	maxHostLen            = 253
	maxLabelLen           = 63
)

var (
	// ErrInvalidHost means the name failed syntactic validation (never queried).
	ErrInvalidHost = errors.New("netguard: invalid host")
	// ErrForbiddenAddress means an answer or dial target is not a public unicast address.
	ErrForbiddenAddress = errors.New("netguard: forbidden address")
	// ErrDNS means resolution failed, returned nothing, or returned too many answers.
	ErrDNS = errors.New("netguard: dns lookup failed")
)

// reservedTLDs mirrors RESERVED_TLDS in packages/shared/src/tls-check.ts.
var reservedTLDs = map[string]bool{
	"localhost": true, "local": true, "internal": true, "test": true, "invalid": true, "example": true,
	"onion": true, "arpa": true, "lan": true, "home": true, "corp": true, "intranet": true,
}

// defaultDeny is the plan's denylist plus ::/96 (deprecated IPv4-compatible addresses,
// e.g. ::127.0.0.1), which Go would otherwise class as global unicast, and 3fff::/20.
// IPv6 must additionally be inside 2000::/3 (globalUnicastV6).
var defaultDeny = mustPrefixes(
	// IPv4
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
	"192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15",
	"198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4", "255.255.255.255/32",
	"168.63.129.16/32", // Azure wireserver
	// IPv6
	"::/128", "::1/128", "::/96", "::ffff:0:0/96", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64",
	"2001::/23", "2001:db8::/32", "2002::/16", "fc00::/7", "fe80::/10", "fec0::/10", "ff00::/8",
	"fd00:ec2::254/128", // AWS IMDS over IPv6
	"3fff::/20",         // documentation (RFC 9637), inside 2000::/3
)

// globalUnicastV6 is the only IPv6 space IANA allocates for global unicast. Every other
// IPv6 address (SRv6 5f00::/16, unallocated 4000::/2, SIIT ::ffff:0:0:0/96, ...) is denied
// before the denylist is consulted (SEC-tls-checker-4).
var globalUnicastV6 = netip.MustParsePrefix("2000::/3")

func mustPrefixes(ss ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(ss))
	for i, s := range ss {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}

// DefaultDenyPrefixes returns a copy of the built-in denylist.
func DefaultDenyPrefixes() []netip.Prefix {
	return append([]netip.Prefix(nil), defaultDeny...)
}

// ParseCIDRs parses a comma-separated CIDR list (TLS_WORKER_DENY_CIDRS). Empty input is nil.
func ParseCIDRs(s string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		p, err := netip.ParsePrefix(part)
		if err != nil {
			return nil, fmt.Errorf("netguard: bad deny CIDR: %w", err)
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

func isPublic(a netip.Addr, deny []netip.Prefix) bool {
	if !a.IsValid() || a.Zone() != "" {
		return false
	}
	a = a.Unmap()
	if !a.IsGlobalUnicast() {
		return false
	}
	if a.Is6() && !globalUnicastV6.Contains(a) {
		return false
	}
	for _, p := range deny {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

// IsPublic reports whether a is a public unicast address under the built-in denylist.
// IPv4-mapped IPv6 addresses are unmapped first.
func IsPublic(a netip.Addr) bool {
	return isPublic(a, defaultDeny)
}

// ValidateHost applies the same rules as HostSchema in packages/shared: ASCII (A-label)
// LDH name, 2+ labels, max 253 chars, numeric and reserved TLDs rejected, no IP literals.
// It returns the lowercase name without a trailing dot.
func ValidateHost(host string) (string, error) {
	h := strings.ToLower(host)
	h = strings.TrimSuffix(h, ".")
	if len(h) == 0 || len(h) > maxHostLen {
		return "", ErrInvalidHost
	}
	labels := strings.Split(h, ".")
	if len(labels) < 2 {
		return "", ErrInvalidHost
	}
	for _, l := range labels {
		if !isLDHLabel(l) {
			return "", ErrInvalidHost
		}
	}
	tld := labels[len(labels)-1]
	if isAllDigits(tld) || reservedTLDs[tld] {
		return "", ErrInvalidHost
	}
	return h, nil
}

func isLDHLabel(l string) bool {
	if len(l) == 0 || len(l) > maxLabelLen || l[0] == '-' || l[len(l)-1] == '-' {
		return false
	}
	for i := 0; i < len(l); i++ {
		c := l[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

func isAllDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// Resolver is the subset of *net.Resolver used here (injectable for tests).
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// NewDNSResolver returns a pure-Go resolver that only ever talks to server ("ip:port"),
// so cluster DNS, /etc/resolv.conf nameservers and the system resolver are never used.
func NewDNSResolver(server string) (*net.Resolver, error) {
	ap, err := netip.ParseAddrPort(server)
	if err != nil || ap.Port() == 0 {
		return nil, fmt.Errorf("netguard: DNS server must be ip:port")
	}
	target := ap.String()
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, target)
		},
	}, nil
}

// Config configures a Guard. Operators can only ADD deny prefixes; defaults always apply.
type Config struct {
	Resolver       Resolver
	ExtraDeny      []netip.Prefix
	DNSTimeout     time.Duration
	ConnectTimeout time.Duration
}

type dialFunc func(ctx context.Context, d *net.Dialer, network, address string) (net.Conn, error)

// Guard resolves and dials one host under the SSRF policy.
type Guard struct {
	resolver       Resolver
	deny           []netip.Prefix
	dnsTimeout     time.Duration
	connectTimeout time.Duration
	dial           dialFunc
}

// testSeam is nil in production builds. Only netguard_e2e.go (build tag qr_e2e) sets it,
// to map fixture hostnames to loopback test servers. There is no env var or flag for it.
var testSeam interface {
	lookup(host string) (netip.AddrPort, bool)
	permits(ap netip.AddrPort) bool
}

// New returns a Guard. Zero timeouts use the defaults.
func New(cfg Config) *Guard {
	g := &Guard{
		resolver:       cfg.Resolver,
		deny:           append(DefaultDenyPrefixes(), cfg.ExtraDeny...),
		dnsTimeout:     cfg.DNSTimeout,
		connectTimeout: cfg.ConnectTimeout,
		dial: func(ctx context.Context, d *net.Dialer, network, address string) (net.Conn, error) {
			return d.DialContext(ctx, network, address)
		},
	}
	if g.dnsTimeout <= 0 {
		g.dnsTimeout = DefaultDNSTimeout
	}
	if g.connectTimeout <= 0 {
		g.connectTimeout = DefaultConnectTimeout
	}
	return g
}

// Allowed reports whether a is public under the default plus operator denylist.
func (g *Guard) Allowed(a netip.Addr) bool {
	return isPublic(a, g.deny)
}

func (g *Guard) permitted(ap netip.AddrPort) bool {
	if testSeam != nil && testSeam.permits(ap) {
		return true
	}
	return ap.Port() == Port && g.Allowed(ap.Addr())
}

// Resolve validates host, resolves it once, requires every answer to be public and
// returns the first answer pinned to port 443.
func (g *Guard) Resolve(ctx context.Context, host string) (netip.AddrPort, error) {
	h, err := ValidateHost(host)
	if err != nil {
		return netip.AddrPort{}, err
	}
	if testSeam != nil {
		if ap, ok := testSeam.lookup(h); ok {
			return ap, nil
		}
	}
	ctx, cancel := context.WithTimeout(ctx, g.dnsTimeout)
	defer cancel()
	// Rooted name: the stub resolver never appends search domains (*.svc, corp suffixes).
	answers, err := g.resolver.LookupNetIP(ctx, "ip", h+".")
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return netip.AddrPort{}, fmt.Errorf("%w: %w", ErrDNS, ctxErr)
		}
		return netip.AddrPort{}, fmt.Errorf("%w: %w", ErrDNS, err)
	}
	if len(answers) == 0 || len(answers) > MaxAddrs {
		return netip.AddrPort{}, fmt.Errorf("%w: %d answers", ErrDNS, len(answers))
	}
	for _, a := range answers {
		if !g.Allowed(a) {
			return netip.AddrPort{}, ErrForbiddenAddress
		}
	}
	return netip.AddrPortFrom(answers[0].Unmap(), Port), nil
}

// Dial connects to the pinned endpoint. It refuses non-public addresses and ports other
// than 443 before dialing, and Control re-checks the socket address before connect().
func (g *Guard) Dial(ctx context.Context, ap netip.AddrPort) (net.Conn, error) {
	if !g.permitted(ap) {
		return nil, ErrForbiddenAddress
	}
	return g.dialPinned(ctx, ap)
}

func (g *Guard) dialPinned(ctx context.Context, ap netip.AddrPort) (net.Conn, error) {
	d := &net.Dialer{Timeout: g.connectTimeout, Control: g.control}
	return g.dial(ctx, d, "tcp", ap.String())
}

// control runs after the socket is created and before connect(); it sees the literal
// address the kernel will connect to, so no later DNS answer can redirect the dial.
func (g *Guard) control(_ string, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil || !g.permitted(ap) {
		return ErrForbiddenAddress
	}
	return nil
}
