package server

// Red-team PoC, tls-checker round 2 (go test -overlay; see run-go-poc.sh). NOT part of the
// application test suite. A FAILING test = the attack worked.
//
// Drives the PRODUCTION worker wiring (NewWorker -> NewDNSResolver -> netguard -> checker ->
// embedded Mozilla anchors) over HTTP. TLS_WORKER_DNS points at a tiny DNS stub on 127.0.0.1
// that answers only *.poc-attacker.eu and NXDOMAINs everything else, so no query leaves the host.

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"quantumready/workers/tls/internal/trust"
)

const rt2Token = "redteam2-token-0123456789abcdef0123456789abcdef"

type rt2DNS struct {
	pc    net.PacketConn
	zone  map[string][]netip.Addr
	mu    sync.Mutex
	asked []string
}

func rt2StartDNS(t *testing.T, zone map[string][]netip.Addr) *rt2DNS {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &rt2DNS{pc: pc, zone: zone}
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if r := s.answer(buf[:n]); r != nil {
				_, _ = pc.WriteTo(r, from)
			}
		}
	}()
	t.Cleanup(func() { pc.Close() })
	return s
}

func (s *rt2DNS) answer(q []byte) []byte {
	if len(q) < 12 {
		return nil
	}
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
	i++
	if i+4 > len(q) {
		return nil
	}
	qtype := binary.BigEndian.Uint16(q[i:])
	qEnd := i + 4
	name := strings.Join(labels, ".")
	s.mu.Lock()
	s.asked = append(s.asked, name)
	s.mu.Unlock()
	addrs, ok := s.zone[name]
	var recs []netip.Addr
	for _, a := range addrs {
		if (qtype == 1 && a.Is4()) || (qtype == 28 && a.Is6()) {
			recs = append(recs, a)
		}
	}
	rcode := uint16(0)
	if !ok {
		rcode = 3
	}
	out := make([]byte, 12)
	copy(out, q[:2])
	binary.BigEndian.PutUint16(out[2:], 0x8180|rcode)
	binary.BigEndian.PutUint16(out[4:], 1)
	binary.BigEndian.PutUint16(out[6:], uint16(len(recs)))
	out = append(out, q[12:qEnd]...)
	for _, a := range recs {
		out = append(out, 0xc0, 0x0c)
		hdr := make([]byte, 10)
		var rdata []byte
		if a.Is4() {
			b := a.As4()
			rdata = b[:]
			binary.BigEndian.PutUint16(hdr[0:], 1)
		} else {
			b := a.As16()
			rdata = b[:]
			binary.BigEndian.PutUint16(hdr[0:], 28)
		}
		binary.BigEndian.PutUint16(hdr[2:], 1)
		binary.BigEndian.PutUint16(hdr[8:], uint16(len(rdata)))
		out = append(out, hdr...)
		out = append(out, rdata...)
	}
	return out
}

// RT2-S1: SSRF end to end through the production worker: every internal AAAA/A form gets
// {"error":"no_public_address"}; nothing is dialed (a dial to these would be connect_failed or timeout).
func TestRT2_ProductionWorkerSSRFEndToEnd(t *testing.T) {
	targets := map[string]string{
		"loop4":  "127.0.0.1", "imds4": "169.254.169.254", "azure": "168.63.129.16", "alibaba": "100.100.100.200",
		"oracle": "192.0.0.192", "loop6": "::1", "mapped": "::ffff:169.254.169.254", "siit": "::ffff:0:a9fe:a9fe",
		"nat64": "64:ff9b::a9fe:a9fe", "nat64local": "64:ff9b:1::a9fe:a9fe", "sixto4": "2002:a9fe:a9fe::1",
		"teredo": "2001:0:4136:e378:8000:63bf:56fe:5601", "srv6": "5f00::1", "unalloc": "4000::1",
		"doc": "3fff::1", "ula": "fd00:ec2::254", "compat": "::a9fe:a9fe", "discard": "100::1",
	}
	zone := map[string][]netip.Addr{}
	for k, v := range targets {
		zone[k+".poc-attacker.eu"] = []netip.Addr{netip.MustParseAddr(v)}
	}
	dns := rt2StartDNS(t, zone)
	anchors, err := trust.Bundled()
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewWorker(WorkerConfig{Addr: "127.0.0.1:0", Token: rt2Token, DNSServer: dns.pc.LocalAddr().String(), Roots: anchors})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler)
	defer ts.Close()
	for k, v := range targets {
		body := `{"checkId":"3f1c2b8e-4a5d-4e6f-8a9b-0c1d2e3f4a5b","host":"` + k + `.poc-attacker.eu"}`
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/check", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+rt2Token)
		start := time.Now()
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		var got map[string]any
		_ = json.Unmarshal(b, &got)
		if got["error"] != "no_public_address" {
			t.Errorf("ATTACK WORKED: %s (%s) -> %d %s", k, v, resp.StatusCode, b)
		}
		if time.Since(start) > time.Second {
			t.Errorf("%s took %s (a dial was attempted?)", k, time.Since(start))
		}
	}
	dns.mu.Lock()
	for _, n := range dns.asked {
		if !strings.HasSuffix(n, ".poc-attacker.eu") {
			t.Errorf("resolver asked the stub for a name outside the test zone: %q", n)
		}
	}
	dns.mu.Unlock()
}

// RT2-S2 (port of round-1 RT-8): auth bypass attempts against the production worker.
func TestRT2_WorkerRequiresToken(t *testing.T) {
	dns := rt2StartDNS(t, map[string][]netip.Addr{"loop.poc-attacker.eu": {netip.MustParseAddr("127.0.0.1")}})
	anchors, _ := trust.Bundled()
	srv, err := NewWorker(WorkerConfig{Addr: "127.0.0.1:0", Token: rt2Token, DNSServer: dns.pc.LocalAddr().String(), Roots: anchors})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler)
	defer ts.Close()
	body := `{"checkId":"3f1c2b8e-4a5d-4e6f-8a9b-0c1d2e3f4a5b","host":"loop.poc-attacker.eu"}`
	for _, a := range []string{"", "Bearer", "Bearer ", "bearer " + rt2Token, "Basic " + rt2Token,
		"Bearer " + rt2Token[:40], "Bearer  " + rt2Token, "Bearer " + strings.ToUpper(rt2Token)} {
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/check", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if a != "" {
			req.Header.Set("Authorization", a)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			continue
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("ATTACK WORKED: Authorization %q -> %d", a, resp.StatusCode)
		}
	}
	dns.mu.Lock()
	defer dns.mu.Unlock()
	if len(dns.asked) != 0 {
		t.Errorf("ATTACK WORKED: unauthenticated requests reached DNS: %v", dns.asked)
	}
	_ = context.Background
}
