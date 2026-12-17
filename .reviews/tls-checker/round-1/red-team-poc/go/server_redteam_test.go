package server

// Red-team PoC, tls-checker round 1 (compiled in via go test -overlay; see run-go-poc.sh).
// Each test asserts the secure behaviour; a failure means the attack worked.

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"quantumready/workers/tls/internal/checker"
)

type rtResolver struct{ calls atomic.Int32 }

func (r *rtResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	r.calls.Add(1)
	return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
}

const rtToken = "redteam-token-0123456789abcdef0123456789abcdef"

// RT-8: reach the production worker (server.NewWorker, real netguard + checker) without
// or with a forged token. Nothing may reach the resolver.
func TestRedTeam_WorkerRequiresToken(t *testing.T) {
	res := &rtResolver{}
	srv, err := NewWorker(WorkerConfig{Addr: "127.0.0.1:0", Token: rtToken, DNSServer: "127.0.0.1:53", Resolver: res})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler)
	defer ts.Close()
	body := `{"checkId":"3f1c2b8e-4a5d-4e6f-8a9b-0c1d2e3f4a5b","host":"loop.poc-attacker.eu"}`
	auths := []string{
		"", "Bearer", "Bearer ", "bearer " + rtToken, "Basic " + rtToken, "Bearer " + rtToken[:31],
		// (A trailing space is trimmed by HTTP header parsing per RFC 9110 and is the same token.)
		"Bearer  " + rtToken, "Bearer " + strings.ToUpper(rtToken),
		"Bearer " + rtToken + "\x00",
	}
	for _, a := range auths {
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/check", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if a != "" {
			req.Header.Set("Authorization", a)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			continue // e.g. Go refuses to send a NUL in a header: not an attack path
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("ATTACK WORKED: Authorization %q -> %d", a, resp.StatusCode)
		}
	}
	// Method/path confusion.
	for _, m := range []string{"GET", "PUT", "OPTIONS"} {
		req, _ := http.NewRequest(m, ts.URL+"/v1/check", strings.NewReader(body))
		resp, err := http.DefaultClient.Do(req)
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				t.Errorf("ATTACK WORKED: %s /v1/check -> 200", m)
			}
		}
	}
	if n := res.calls.Load(); n != 0 {
		t.Errorf("ATTACK WORKED: resolver called %d times without a valid token", n)
	}
	// With the right token, the internal answer is still refused (no_public_address).
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/check", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+rtToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	buf := make([]byte, 256)
	n, _ := resp.Body.Read(buf)
	if !strings.Contains(string(buf[:n]), `"no_public_address"`) {
		t.Errorf("ATTACK WORKED: authenticated check of loopback answer returned %s", buf[:n])
	}
}

// RT-9: worker slot starvation. Routes waits for a free slot with no deadline other than
// the caller's context. Measures that a 9th request is held while 8 slow checks run.
// Informational: only the (authenticated) consumer can reach the worker.
func TestRedTeam_WorkerSlotsQueueWithoutDeadline(t *testing.T) {
	release := make(chan struct{})
	h, err := Routes(Config{Token: rtToken, MaxConcurrent: 8, Check: func(ctx context.Context, _ string) checker.Result {
		select {
		case <-release:
		case <-ctx.Done():
		}
		return checker.Result{Error: checker.ErrTimeout}
	}})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(h)
	defer ts.Close()
	defer close(release)
	body := `{"checkId":"3f1c2b8e-4a5d-4e6f-8a9b-0c1d2e3f4a5b","host":"slow.poc-attacker.eu"}`
	for i := 0; i < 8; i++ {
		go func() {
			req, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/check", strings.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Authorization", "Bearer "+rtToken)
			if resp, err := http.DefaultClient.Do(req); err == nil {
				resp.Body.Close()
			}
		}()
	}
	time.Sleep(200 * time.Millisecond)
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/v1/check", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+rtToken)
	start := time.Now()
	resp, err := http.DefaultClient.Do(req)
	if err == nil {
		resp.Body.Close()
		t.Logf("9th request answered %d after %s", resp.StatusCode, time.Since(start))
	} else {
		t.Logf("INFO: 9th request held for %s until the caller gave up (no server-side 503)", time.Since(start).Round(time.Millisecond))
	}
}
