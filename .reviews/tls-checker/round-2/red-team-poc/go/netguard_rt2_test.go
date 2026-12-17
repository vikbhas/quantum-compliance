package netguard

// Red-team PoC, tls-checker round 2. Overlaid together with the round-1 file
// (../../round-1/red-team-poc/go/netguard_redteam_test.go), whose DNS stub (rtStartDNS) and
// recording guard (rtGuard) it reuses: the worker's REAL pure-Go resolver talks to a stub on
// 127.0.0.1 and the dialer only records (no connect to any resolved address).
// A FAILING test = the attack worked.

import (
	"context"
	"errors"
	"testing"
)

// RT2-N1: AAAA answers outside 2000::/3 and embedded-IPv4 forms (round-2 allowlist), plus
// special-purpose space inside 2000::/3, through the real resolver.
func TestRT2_IPv6FormsThroughRealResolver(t *testing.T) {
	denied := []string{
		// outside 2000::/3
		"4000::1", "5f00::1", "1::1", "100::1", "100::ffff:a9fe:a9fe", "8000::1", "e000::1", "fe00::1",
		// embedded IPv4: mapped, SIIT, compatible, NAT64 (well-known + local-use), 6to4, Teredo
		"::ffff:127.0.0.1", "::ffff:169.254.169.254", "::ffff:0:7f00:1", "::ffff:0:a9fe:a9fe", "::127.0.0.1",
		"64:ff9b::a9fe:a9fe", "64:ff9b:1::a9fe:a9fe", "2002:7f00:1::1", "2002:a9fe:a9fe::1",
		"2001:0:4136:e378:8000:63bf:80ff:fffe", "2001:0:a9fe:a9fe::1",
		// inside 2000::/3 but special-purpose
		"2001:db8::1", "3fff::1", "3fff:fff:ffff:ffff:ffff:ffff:ffff:ffff", "2001:2::1", "2001:10::1", "2001:20::1",
		// ULA / link-local / site-local / multicast / IMDS
		"fd00:ec2::254", "fe80::1", "fec0::1", "ff02::1", "fc00::1",
	}
	zone := rtZone{}
	names := map[string]string{}
	for i, a := range denied {
		n := "n" + itoa(i) + ".poc-attacker.eu."
		zone[n] = rtStatic(rtAAAA(a))
		names[n] = a
	}
	// Mixed: one public AAAA plus one forbidden form; must still be refused.
	zone["mixed.poc-attacker.eu."] = rtStatic(rtAAAA("2a00:1450:4001:80b::200e"), rtAAAA("5f00::1"))
	names["mixed.poc-attacker.eu."] = "2a00:1450:4001:80b::200e + 5f00::1"
	dns := rtStartDNS(t, zone)
	g, dialed := rtGuard(t, dns)
	for n, a := range names {
		ap, err := g.Resolve(context.Background(), n[:len(n)-1])
		if err == nil {
			_, _ = g.Dial(context.Background(), ap)
			t.Errorf("ATTACK WORKED: %s (AAAA %s) resolved to %s", n, a, ap)
			continue
		}
		if !errors.Is(err, ErrForbiddenAddress) {
			t.Errorf("%s (AAAA %s): unexpected %v", n, a, err)
		}
	}
	if len(*dialed) != 0 {
		t.Errorf("ATTACK WORKED: dialed %v", *dialed)
	}
	// Control: a normal global unicast AAAA resolves and is dialed (recorder) on :443.
	zone2 := rtZone{"ok.poc-attacker.eu.": rtStatic(rtAAAA("2a00:1450:4001:80b::200e"))}
	g2, dialed2 := rtGuard(t, rtStartDNS(t, zone2))
	ap, err := g2.Resolve(context.Background(), "ok.poc-attacker.eu")
	if err != nil {
		t.Fatalf("control: %v", err)
	}
	_, _ = g2.Dial(context.Background(), ap)
	if len(*dialed2) != 1 {
		t.Fatalf("control not dialed: %v", *dialed2)
	}
}

// RT2-N2: rebinding inside one resolution: the stub answers a public A first and a private
// AAAA (and vice versa); and a TTL-0 name flips between two lookups. All must fail closed.
func TestRT2_RebindingVariants(t *testing.T) {
	zone := rtZone{
		"flip.poc-attacker.eu.": func(qtype uint16, n int) []rtRecord {
			if n == 1 {
				return []rtRecord{rtA("93.184.215.14")}
			}
			return []rtRecord{rtA("127.0.0.1")}
		},
		"split.poc-attacker.eu.": func(qtype uint16, _ int) []rtRecord {
			return []rtRecord{rtA("93.184.215.14"), rtAAAA("::1")}
		},
	}
	dns := rtStartDNS(t, zone)
	g, dialed := rtGuard(t, dns)
	ap, err := g.Resolve(context.Background(), "flip.poc-attacker.eu")
	if err != nil {
		t.Fatalf("first flip lookup: %v", err)
	}
	_, _ = g.Dial(context.Background(), ap)
	if _, err := g.Resolve(context.Background(), "flip.poc-attacker.eu"); !errors.Is(err, ErrForbiddenAddress) {
		t.Errorf("ATTACK WORKED: second lookup after rebinding -> %v", err)
	}
	if _, err := g.Resolve(context.Background(), "split.poc-attacker.eu"); !errors.Is(err, ErrForbiddenAddress) {
		t.Errorf("ATTACK WORKED: A public + AAAA ::1 -> %v", err)
	}
	for _, d := range *dialed {
		if d != "93.184.215.14:443" {
			t.Errorf("ATTACK WORKED: dialed %s", d)
		}
	}
	if q := dns.queries("flip.poc-attacker.eu.", 1); q != 2 {
		t.Logf("A queries for flip: %d (one per check expected)", q)
	}
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b []byte
	for i > 0 {
		b = append([]byte{byte('0' + i%10)}, b...)
		i /= 10
	}
	return string(b)
}
