package netguard

import (
	"net/netip"
	"strings"
	"testing"
)

func FuzzValidateHost(f *testing.F) {
	for _, s := range []string{
		"example.com", "Example.COM.", "localhost", "127.1", "0x7f.1", "2130706433", "[::1]", "a@b",
		"x.internal", "xn--mnchen-3ya.de", "münchen.de", "a..b", "-a.b", strings.Repeat("a.", 130),
		"example.com:443", "\x00", "169.254.169.254", "metadata.google.internal",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, in string) {
		out, err := ValidateHost(in)
		if err != nil {
			return
		}
		if len(out) == 0 || len(out) > 253 || strings.ToLower(out) != out {
			t.Fatalf("bad normalisation %q -> %q", in, out)
		}
		if strings.ContainsAny(out, ":/@[]% \\") {
			t.Fatalf("forbidden char in %q", out)
		}
		if _, err := netip.ParseAddr(out); err == nil {
			t.Fatalf("IP literal accepted: %q", out)
		}
		again, err := ValidateHost(out)
		if err != nil || again != out {
			t.Fatalf("not idempotent: %q -> %q (%v)", out, again, err)
		}
	})
}

func FuzzIsPublic(f *testing.F) {
	for _, s := range []string{"127.0.0.1", "::ffff:127.0.0.1", "8.8.8.8", "64:ff9b::7f00:1", "fe80::1", "2606:4700::1111"} {
		b, _ := netip.MustParseAddr(s).MarshalBinary()
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		a, ok := netip.AddrFromSlice(b)
		if !ok {
			return
		}
		pub := IsPublic(a)
		if pub != IsPublic(a.Unmap()) {
			t.Fatalf("mapped/unmapped disagree for %s", a)
		}
		u := a.Unmap()
		if pub && (u.IsLoopback() || u.IsPrivate() || u.IsLinkLocalUnicast() || u.IsMulticast() || u.IsUnspecified()) {
			t.Fatalf("non-public address allowed: %s", a)
		}
	})
}
