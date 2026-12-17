//go:build qr_e2e

package netguard

import (
	"errors"
	"net/netip"
	"strings"
	"sync"
)

// E2EMarker is compiled only into qr_e2e builds. CI asserts that the production
// tlsworker binary contains neither this string nor any netguard.e2e* symbol.
const E2EMarker = "qr_e2e: netguard e2e seam active"

const e2eFixtureSuffix = ".e2e-fixture.eu"

type e2eMap struct {
	mu    sync.RWMutex
	hosts map[string]netip.AddrPort
}

var e2eFixtures = &e2eMap{hosts: map[string]netip.AddrPort{}}

func init() { testSeam = e2eFixtures }

func (m *e2eMap) lookup(host string) (netip.AddrPort, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	ap, ok := m.hosts[host]
	return ap, ok
}

func (m *e2eMap) permits(ap netip.AddrPort) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, v := range m.hosts {
		if v == ap {
			return true
		}
	}
	return false
}

// E2EMapHost maps a fixture hostname (*.e2e-fixture.eu) to a loopback test server.
// Anything else is refused, so even an e2e build cannot be pointed at a private network.
func E2EMapHost(host string, ap netip.AddrPort) error {
	h, err := ValidateHost(host)
	if err != nil || !strings.HasSuffix(h, e2eFixtureSuffix) {
		return errors.New("netguard: e2e host must be *.e2e-fixture.eu")
	}
	if !ap.Addr().IsLoopback() {
		return errors.New("netguard: e2e target must be loopback")
	}
	e2eFixtures.mu.Lock()
	defer e2eFixtures.mu.Unlock()
	e2eFixtures.hosts[h] = ap
	return nil
}
