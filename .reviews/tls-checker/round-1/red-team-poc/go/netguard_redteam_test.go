package netguard

// Red-team PoC, tls-checker round 1. NOT part of the application test suite.
// Compiled into package netguard via `go test -overlay` (see run-go-poc.sh) so it can use
// unexported fields (Guard.dial) without modifying application code.
//
// Convention: each test asserts the SECURE behaviour. A failing test = the attack worked.
//
// Everything here is local: a hand-written DNS stub on 127.0.0.1 (UDP+TCP) answers the
// worker's real pure-Go resolver (NewDNSResolver); Guard.dial is replaced by a recorder so no
// TCP connection to any resolved address is ever opened.

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// ---------------------------------------------------------------- DNS stub

type rtRecord struct {
	typ   uint16 // 1 A, 28 AAAA, 5 CNAME
	ttl   uint32
	addr  netip.Addr
	cname string
}

// rtZone answers per (lowercased, rooted) name. fn receives the 1-based query count for
// that name+type so it can implement rebinding (public first, private later).
type rtZone map[string]func(qtype uint16, n int) []rtRecord

type rtDNS struct {
	zone   rtZone
	mu     sync.Mutex
	counts map[string]int
	udp    net.PacketConn
	tcp    net.Listener
}

func rtStartDNS(t *testing.T, zone rtZone) *rtDNS {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", pc.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	s := &rtDNS{zone: zone, counts: map[string]int{}, udp: pc, tcp: ln}
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if resp := s.answer(buf[:n]); resp != nil {
				_, _ = pc.WriteTo(resp, from)
			}
		}
	}()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(3 * time.Second))
				var l [2]byte
				if _, err := c.Read(l[:]); err != nil {
					return
				}
				msg := make([]byte, binary.BigEndian.Uint16(l[:]))
				if _, err := ioReadFull(c, msg); err != nil {
					return
				}
				resp := s.answer(msg)
				out := make([]byte, 2+len(resp))
				binary.BigEndian.PutUint16(out, uint16(len(resp)))
				copy(out[2:], resp)
				_, _ = c.Write(out)
			}()
		}
	}()
	t.Cleanup(func() { pc.Close(); ln.Close() })
	return s
}

func ioReadFull(c net.Conn, b []byte) (int, error) {
	n := 0
	for n < len(b) {
		m, err := c.Read(b[n:])
		n += m
		if err != nil {
			return n, err
		}
	}
	return n, nil
}

func (s *rtDNS) addr() string { return s.udp.LocalAddr().String() }

func (s *rtDNS) queries(name string, qtype uint16) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.counts[rtKey(name, qtype)]
}

func rtKey(name string, qtype uint16) string { return name + "/" + string(rune('0'+qtype%10)) + string(rune('0'+qtype/10)) }

func rtEncodeName(name string) []byte {
	var out []byte
	for _, l := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		out = append(out, byte(len(l)))
		out = append(out, l...)
	}
	return append(out, 0)
}

func (s *rtDNS) answer(q []byte) []byte {
	if len(q) < 12 {
		return nil
	}
	// parse the single question
	i := 12
	var labels []string
	for i < len(q) && q[i] != 0 {
		l := int(q[i])
		if i+1+l > len(q) {
			return nil
		}
		labels = append(labels, strings.ToLower(string(q[i+1:i+1+l])))
		i += 1 + l
	}
	i++ // zero label
	if i+4 > len(q) {
		return nil
	}
	qtype := binary.BigEndian.Uint16(q[i:])
	qEnd := i + 4
	name := strings.Join(labels, ".") + "."

	s.mu.Lock()
	s.counts[rtKey(name, qtype)]++
	n := s.counts[rtKey(name, qtype)]
	s.mu.Unlock()

	var recs []rtRecord
	rcode := uint16(3) // NXDOMAIN
	if fn, ok := s.zone[name]; ok {
		rcode = 0
		for _, r := range fn(qtype, n) {
			if r.typ == qtype || r.typ == 5 {
				recs = append(recs, r)
			}
		}
	}
	out := make([]byte, 12)
	copy(out, q[:2])
	binary.BigEndian.PutUint16(out[2:], 0x8180|rcode)
	binary.BigEndian.PutUint16(out[4:], 1)
	binary.BigEndian.PutUint16(out[6:], uint16(len(recs)))
	out = append(out, q[12:qEnd]...)
	owner := name
	for _, r := range recs {
		out = append(out, rtEncodeName(owner)...)
		var rdata []byte
		switch r.typ {
		case 1:
			b := r.addr.As4()
			rdata = b[:]
		case 28:
			b := r.addr.As16()
			rdata = b[:]
		case 5:
			rdata = rtEncodeName(r.cname)
		}
		hdr := make([]byte, 10)
		binary.BigEndian.PutUint16(hdr[0:], r.typ)
		binary.BigEndian.PutUint16(hdr[2:], 1)
		binary.BigEndian.PutUint32(hdr[4:], r.ttl)
		binary.BigEndian.PutUint16(hdr[8:], uint16(len(rdata)))
		out = append(out, hdr...)
		out = append(out, rdata...)
		if r.typ == 5 {
			owner = r.cname
		}
	}
	return out
}

func rtA(s string) rtRecord    { return rtRecord{typ: 1, addr: netip.MustParseAddr(s)} }
func rtAAAA(s string) rtRecord { return rtRecord{typ: 28, addr: netip.MustParseAddr(s)} }
func rtCNAME(target string, then ...rtRecord) []rtRecord {
	return append([]rtRecord{{typ: 5, cname: target}}, then...)
}
func rtStatic(rs ...rtRecord) func(uint16, int) []rtRecord {
	return func(uint16, int) []rtRecord { return rs }
}

// rtGuard builds a production-shaped Guard on the stub resolver whose dialer only records.
func rtGuard(t *testing.T, dns *rtDNS) (*Guard, *[]string) {
	t.Helper()
	r, err := NewDNSResolver(dns.addr())
	if err != nil {
		t.Fatal(err)
	}
	g := New(Config{Resolver: r})
	var mu sync.Mutex
	dialed := &[]string{}
	g.dial = func(ctx context.Context, d *net.Dialer, network, address string) (net.Conn, error) {
		// Run the real Control hook exactly like net.Dialer would before connect().
		if err := d.Control(network, address, nil); err != nil {
			return nil, err
		}
		mu.Lock()
		*dialed = append(*dialed, address)
		mu.Unlock()
		return nil, errors.New("redteam: recorder, no real connect")
	}
	return g, dialed
}

// ---------------------------------------------------------------- attacks

// RT-1: names on public DNS that point at internal targets, through the real resolver.
func TestRedTeam_DNSAnswersToInternalTargetsNeverDialed(t *testing.T) {
	zone := rtZone{
		"loop.poc-attacker.eu.":         rtStatic(rtA("127.0.0.1")),
		"meta.poc-attacker.eu.":         rtStatic(rtA("169.254.169.254")),
		"ecs.poc-attacker.eu.":          rtStatic(rtA("169.254.170.2")),
		"alibaba.poc-attacker.eu.":      rtStatic(rtA("100.100.100.200")),
		"oracle.poc-attacker.eu.":       rtStatic(rtA("192.0.0.192")),
		"rfc1918.poc-attacker.eu.":      rtStatic(rtA("10.0.0.5")),
		"zero.poc-attacker.eu.":         rtStatic(rtA("0.0.0.0")),
		"bcast.poc-attacker.eu.":        rtStatic(rtA("255.255.255.255")),
		"v6loop.poc-attacker.eu.":       rtStatic(rtAAAA("::1")),
		"mapped.poc-attacker.eu.":       rtStatic(rtAAAA("::ffff:127.0.0.1")),
		"mappedmeta.poc-attacker.eu.":   rtStatic(rtAAAA("::ffff:169.254.169.254")),
		"compat.poc-attacker.eu.":       rtStatic(rtAAAA("::127.0.0.1")),
		"nat64.poc-attacker.eu.":        rtStatic(rtAAAA("64:ff9b::a9fe:a9fe")),
		"nat64local.poc-attacker.eu.":   rtStatic(rtAAAA("64:ff9b:1::a9fe:a9fe")),
		"6to4.poc-attacker.eu.":         rtStatic(rtAAAA("2002:7f00:1::1")),
		"teredo.poc-attacker.eu.":       rtStatic(rtAAAA("2001:0:4136:e378:8000:63bf:80ff:fffe")),
		"ula.poc-attacker.eu.":          rtStatic(rtAAAA("fd00:ec2::254")),
		"linklocal6.poc-attacker.eu.":   rtStatic(rtAAAA("fe80::1")),
		"sitelocal.poc-attacker.eu.":    rtStatic(rtAAAA("fec0::1")),
		"mcast6.poc-attacker.eu.":       rtStatic(rtAAAA("ff02::1")),
		"cname.poc-attacker.eu.":        rtStatic(rtCNAME("internal.victim-corp.eu.", rtA("10.1.2.3"))...),
		"cnamemeta.poc-attacker.eu.":    rtStatic(rtCNAME("x.poc-attacker.eu.", rtA("169.254.169.254"))...),
		"mixed.poc-attacker.eu.":        rtStatic(rtA("1.1.1.1"), rtA("127.0.0.1")),
		"mixedfamily.poc-attacker.eu.":  rtStatic(rtA("1.1.1.1"), rtAAAA("::1")),
		"mixedmapped.poc-attacker.eu.":  rtStatic(rtA("1.1.1.1"), rtAAAA("::ffff:10.0.0.1")),
		"nip-style.127.0.0.1.poc-attacker.eu.": rtStatic(rtA("127.0.0.1")),
	}
	dns := rtStartDNS(t, zone)
	g, dialed := rtGuard(t, dns)
	for name := range zone {
		host := strings.TrimSuffix(name, ".")
		ap, err := g.Resolve(context.Background(), host)
		if err == nil {
			_, _ = g.Dial(context.Background(), ap)
			t.Errorf("ATTACK WORKED: %s resolved to %s and was handed to the dialer", host, ap)
		}
	}
	if len(*dialed) > 0 {
		t.Errorf("ATTACK WORKED: dialer reached %v", *dialed)
	}
}

// RT-2: DNS rebinding with TTL 0. First A query returns a public address, every later
// query returns 127.0.0.1. The guard must resolve once and dial only the pinned address.
func TestRedTeam_DNSRebindingTTL0(t *testing.T) {
	zone := rtZone{
		"rebind.poc-attacker.eu.": func(qtype uint16, n int) []rtRecord {
			if qtype != 1 {
				return nil
			}
			if n == 1 {
				return []rtRecord{{typ: 1, ttl: 0, addr: netip.MustParseAddr("1.1.1.1")}}
			}
			return []rtRecord{{typ: 1, ttl: 0, addr: netip.MustParseAddr("127.0.0.1")}}
		},
	}
	dns := rtStartDNS(t, zone)
	g, dialed := rtGuard(t, dns)
	ap, err := g.Resolve(context.Background(), "rebind.poc-attacker.eu")
	if err != nil {
		t.Fatalf("first resolve should succeed: %v", err)
	}
	_, _ = g.Dial(context.Background(), ap)
	if q := dns.queries("rebind.poc-attacker.eu.", 1); q != 1 {
		t.Errorf("expected exactly 1 A query per check, got %d", q)
	}
	for _, d := range *dialed {
		if d != "1.1.1.1:443" {
			t.Errorf("ATTACK WORKED: dialed %s instead of the pinned public address", d)
		}
	}
	// Second check of the same name sees the private answer and must fail closed.
	if _, err := g.Resolve(context.Background(), "rebind.poc-attacker.eu"); !errors.Is(err, ErrForbiddenAddress) {
		t.Errorf("ATTACK WORKED: rebound answer accepted: %v", err)
	}
}

// RT-3: IP-literal encodings and reserved names must never reach DNS at all.
func TestRedTeam_HostEncodingsNeverQueried(t *testing.T) {
	dns := rtStartDNS(t, rtZone{})
	g, dialed := rtGuard(t, dns)
	inputs := []string{
		"127.0.0.1", "127.1", "2130706433", "0x7f000001", "0x7f.1", "017700000001", "0177.0.0.1",
		"[::1]", "::1", "::ffff:127.0.0.1", "[::ffff:7f00:1]", "169.254.169.254", "169.254.169.254.",
		"localhost", "localhost.", "LOCALHOST", "foo.localhost", "metadata.google.internal",
		"redis.local", "x.lan", "1.2.3.4.", "127.0.0.1:443", "a@b.com",
		"pq.example.com:8443", "pq.example.com/x", "-a.com", "a-.com", "a..com", "", ".",
		strings.Repeat("a", 64) + ".com", "xn--.com",
	}
	for _, in := range inputs {
		if _, err := g.Resolve(context.Background(), in); err == nil {
			t.Errorf("ATTACK WORKED: %q accepted", in)
		}
	}
	dns.mu.Lock()
	defer dns.mu.Unlock()
	for k, v := range dns.counts {
		t.Errorf("ATTACK WORKED: DNS was queried for %s (%d)", k, v)
	}
	if len(*dialed) > 0 {
		t.Errorf("ATTACK WORKED: dialed %v", *dialed)
	}
}

// RT-4 (informational): ValidateHost accepts hex-looking names that the WHATWG URL parser in
// the web tier would turn into IPv4 (0x7f.0x0.0x0.0x1). Go's resolver never interprets them
// as IP literals, so they become ordinary DNS names; verify that holds.
func TestRedTeam_HexDottedNameIsNotAnIPLiteralInGo(t *testing.T) {
	h, err := ValidateHost("0x7f.0x0.0x0.0x1")
	if err != nil {
		t.Skipf("rejected by ValidateHost (fine): %v", err)
	}
	dns := rtStartDNS(t, rtZone{})
	g, dialed := rtGuard(t, dns)
	if _, err := g.Resolve(context.Background(), h); err == nil {
		t.Errorf("ATTACK WORKED: %s resolved", h)
	}
	if dns.queries("0x7f.0x0.0x0.0x1.", 1) == 0 {
		t.Errorf("expected the name to be sent to DNS as a name, not parsed as an IP")
	}
	if len(*dialed) > 0 {
		t.Errorf("ATTACK WORKED: dialed %v", *dialed)
	}
}

// RT-5: Dial/Control must refuse anything not public:443 even when the resolver is bypassed.
func TestRedTeam_DialControlRefusesInternalEvenWhenHandedDirectly(t *testing.T) {
	g := New(Config{Resolver: nil})
	for _, s := range []string{
		"127.0.0.1:443", "[::1]:443", "[::ffff:127.0.0.1]:443", "169.254.169.254:443",
		"[::ffff:a9fe:a9fe]:443", "1.1.1.1:22", "1.1.1.1:80", "[64:ff9b::a9fe:a9fe]:443",
	} {
		ap := netip.MustParseAddrPort(s)
		if c, err := g.Dial(context.Background(), ap); err == nil {
			c.Close()
			t.Errorf("ATTACK WORKED: Dial(%s) succeeded", s)
		}
		if err := g.control("tcp", s, syscall.RawConn(nil)); err == nil {
			t.Errorf("ATTACK WORKED: control accepted %s", s)
		}
	}
	for _, s := range []string{"[fe80::1%lo0]:443", "localhost:443", "127.1:443"} {
		if err := g.control("tcp", s, nil); err == nil {
			t.Errorf("ATTACK WORKED: control accepted %s", s)
		}
	}
}

// RT-6: SIIT "IPv4-translated" addresses (RFC 2765 ::ffff:0:0:0/96) and other embedded-IPv4
// IPv6 forms that Go classes as global unicast. These reach an internal IPv4 target only
// through a stateless translator on the egress path, so this is defence in depth.
func TestRedTeam_EmbeddedIPv4FormsDenied(t *testing.T) {
	for _, s := range []string{
		"::ffff:0:7f00:1",   // RFC 2765 IPv4-translated 127.0.0.1
		"::ffff:0:a9fe:a9fe", // RFC 2765 IPv4-translated 169.254.169.254
	} {
		if IsPublic(netip.MustParseAddr(s)) {
			t.Errorf("FINDING: %s (embeds a private IPv4) is classed public", s)
		}
	}
}

// RT-7 (informational): the "pure Go resolver pointed at a public resolver" still consults
// the local hosts file before DNS (Go honours nsswitch/hosts order even with a custom Dial).
func TestRedTeam_ResolverConsultsHostsFile(t *testing.T) {
	// Port 9 (discard) on loopback: nothing answers, so any result must come from /etc/hosts.
	r, err := NewDNSResolver("127.0.0.1:9")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	got, err := r.LookupNetIP(ctx, "ip", "localhost.")
	if err == nil && len(got) > 0 {
		t.Logf("INFO: NewDNSResolver answered %q from the hosts file without DNS: %v", "localhost.", got)
		t.Errorf("FINDING (INFO): resolver is not DNS-only; /etc/hosts entries are honoured")
	}
}
