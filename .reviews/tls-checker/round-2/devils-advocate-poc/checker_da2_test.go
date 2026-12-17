package checker

// Devil's-advocate round-2 PoC (overlay only; nothing is copied into workers/).
// Real-world, valid-TLS servers whose leaf certificate Go's x509 parser refuses are
// published as not_tls (graded F, "not a TLS server"). Servers are openssl s_server on
// loopback, started by run-da-poc.sh, ports passed in DA_PORTS ("name=port,...").

import (
	"context"
	"net/netip"
	"os"
	"strings"
	"testing"
)

func TestDA2_UnparsableButValidLeafIsNotNotTLS(t *testing.T) {
	spec := os.Getenv("DA_PORTS")
	if spec == "" {
		t.Skip("run via run-da-poc.sh")
	}
	for _, kv := range strings.Split(spec, ",") {
		name, port, _ := strings.Cut(kv, "=")
		t.Run(name, func(t *testing.T) {
			ap := netip.MustParseAddrPort("127.0.0.1:" + port)
			res := Check(context.Background(), "da-poc.eu", Options{Network: &fakeNet{ap: ap}, Roots: testAnchors(t)})
			fn := &fakeNet{ap: ap}; res = Check(context.Background(), "da-poc.eu", Options{Network: fn, Roots: testAnchors(t)}); t.Logf("%s -> dials=%d observation=%+v error=%q", name, fn.dials.Load(), res.Observation, res.Error)
			if res.Error == ErrNotTLS {
				t.Errorf("%s: a real TLS server was classified not_tls (graded F, 'did not complete a TLS handshake')", name)
			}
		})
	}
}
