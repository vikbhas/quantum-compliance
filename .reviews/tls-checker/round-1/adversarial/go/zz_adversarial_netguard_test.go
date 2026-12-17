package netguard

// Adversarial netguard probes (test-engineer, round 1). Copy into internal/netguard/ to run:
//   go test -race -run TestAdv -v ./internal/netguard/

import (
	"net/netip"
	"testing"
)

func TestAdvNonRoutableSpecialPurposeDenied(t *testing.T) {
	for _, s := range []string{
		"3fff::1",              // RFC 9637 documentation prefix 3fff::/20 (2024)
		"5f00::1",              // RFC 9602 SRv6 SIDs 5f00::/16
		"::ffff:0:7f00:1",      // RFC 2765 IPv4-translated ::ffff:0:0:0/96 -> 127.0.0.1 via SIIT
		"::ffff:0:a9fe:a9fe",   // same, 169.254.169.254
	} {
		if IsPublic(netip.MustParseAddr(s)) {
			t.Errorf("%s is treated as public", s)
		}
	}
}

func TestAdvPublicNeighboursAllowed(t *testing.T) {
	for _, s := range []string{"1.1.1.1", "100.63.255.255", "100.128.0.0", "172.15.255.255", "172.32.0.0",
		"192.167.255.255", "192.169.0.0", "198.17.255.255", "198.20.0.0", "223.255.255.255", "2606:4700::1111",
		"2a00:1450:4001::1", "::ffff:8.8.8.8"} {
		if !IsPublic(netip.MustParseAddr(s)) {
			t.Errorf("%s should be public", s)
		}
	}
}
