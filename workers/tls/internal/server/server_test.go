package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"quantumready/workers/tls/internal/checker"
	"quantumready/workers/tls/internal/trust"
)

const (
	token   = "test-token-0123456789abcdef0123456789abcdef"
	checkID = "3f1c2b8e-4a5d-4e6f-8a9b-0c1d2e3f4a5b"
)

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func testRoutes(t *testing.T, check CheckFunc) (http.Handler, *syncBuf) {
	t.Helper()
	logs := &syncBuf{}
	h, err := Routes(Config{Token: token, Check: check, Logger: slog.New(slog.NewJSONHandler(logs, nil))})
	if err != nil {
		t.Fatal(err)
	}
	return h, logs
}

func okCheck(_ context.Context, _ string) checker.Result {
	return checker.Result{Error: checker.ErrDNSFailed}
}

func post(h http.Handler, body string, mut func(*http.Request)) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/v1/check", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	req.RemoteAddr = "203.0.113.77:51234"
	if mut != nil {
		mut(req)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func validBody() string {
	return `{"checkId":"` + checkID + `","host":"example.com"}`
}

func TestHealthz(t *testing.T) {
	h, _ := testRoutes(t, okCheck)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK || rec.Body.String() != `{"status":"ok"}` {
		t.Fatalf("%d %q", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal("missing nosniff")
	}
}

func TestHealthzRejectsOtherMethods(t *testing.T) {
	h, _ := testRoutes(t, okCheck)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/healthz", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d", rec.Code)
	}
}

func TestUnknownRouteIs404(t *testing.T) {
	h, _ := testRoutes(t, okCheck)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/debug/pprof/", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d", rec.Code)
	}
}

func TestCheckHappyPath(t *testing.T) {
	var gotHost string
	h, logs := testRoutes(t, func(_ context.Context, host string) checker.Result {
		gotHost = host
		return checker.Result{Observation: &checker.Observation{TLSVersion: "1.3", KexGroup: "X25519MLKEM768", X25519MLKEM768: true}}
	})
	rec := post(h, validBody(), nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	if gotHost != "example.com" {
		t.Fatalf("host %q", gotHost)
	}
	var res checker.Result
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil || res.Observation == nil || res.Observation.KexGroup != "X25519MLKEM768" {
		t.Fatalf("%v %s", err, rec.Body)
	}
	if rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("Content-Type") != "application/json" {
		t.Fatal("headers")
	}
	// I3: logs carry checkId, host, outcome, duration only. Never the caller IP or the token.
	l := logs.String()
	for _, want := range []string{checkID, "example.com", `"outcome":"ok"`, "durationMs"} {
		if !strings.Contains(l, want) {
			t.Fatalf("log missing %q: %s", want, l)
		}
	}
	for _, bad := range []string{"203.0.113.77", token, "Bearer"} {
		if strings.Contains(l, bad) {
			t.Fatalf("log leaks %q: %s", bad, l)
		}
	}
}

func TestCheckErrorOutcomeLogged(t *testing.T) {
	h, logs := testRoutes(t, okCheck)
	rec := post(h, validBody(), nil)
	if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != `{"error":"dns_failed"}` {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if !strings.Contains(logs.String(), `"outcome":"dns_failed"`) {
		t.Fatal(logs.String())
	}
}

func TestCheckAuth(t *testing.T) {
	called := false
	h, _ := testRoutes(t, func(context.Context, string) checker.Result { called = true; return checker.Result{} })
	for name, mut := range map[string]func(*http.Request){
		"missing":      func(r *http.Request) { r.Header.Del("Authorization") },
		"wrong":        func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+strings.Repeat("x", len(token))) },
		"prefix":       func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+token[:10]) },
		"longer":       func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+token+"x") },
		"no scheme":    func(r *http.Request) { r.Header.Set("Authorization", token) },
		"basic scheme": func(r *http.Request) { r.Header.Set("Authorization", "Basic "+token) },
	} {
		rec := post(h, validBody(), mut)
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("%s: status %d", name, rec.Code)
		}
	}
	if called {
		t.Fatal("check ran without auth")
	}
}

func TestCheckRejectsBadRequests(t *testing.T) {
	called := false
	h, _ := testRoutes(t, func(context.Context, string) checker.Result { called = true; return checker.Result{} })
	cases := map[string]struct {
		body string
		mut  func(*http.Request)
		code int
	}{
		"content type":   {validBody(), func(r *http.Request) { r.Header.Set("Content-Type", "text/plain") }, http.StatusUnsupportedMediaType},
		"not json":       {"{", nil, http.StatusBadRequest},
		"unknown field":  {`{"checkId":"` + checkID + `","host":"example.com","port":22}`, nil, http.StatusBadRequest},
		"trailing data":  {validBody() + `{}`, nil, http.StatusBadRequest},
		"bad uuid":       {`{"checkId":"x","host":"example.com"}`, nil, http.StatusBadRequest},
		"invalid host":   {`{"checkId":"` + checkID + `","host":"127.0.0.1"}`, nil, http.StatusBadRequest},
		"internal host":  {`{"checkId":"` + checkID + `","host":"metadata.google.internal"}`, nil, http.StatusBadRequest},
		"too large":      {`{"checkId":"` + checkID + `","host":"` + strings.Repeat("a", 2000) + `.com"}`, nil, http.StatusRequestEntityTooLarge},
		"missing fields": {`{}`, nil, http.StatusBadRequest},
	}
	for name, c := range cases {
		rec := post(h, c.body, c.mut)
		if rec.Code != c.code {
			t.Errorf("%s: status %d, want %d (%s)", name, rec.Code, c.code, rec.Body)
		}
		if strings.Contains(rec.Body.String(), "json:") {
			t.Errorf("%s: raw decoder error leaked: %s", name, rec.Body)
		}
	}
	if called {
		t.Fatal("check ran on a bad request")
	}
}

func TestCheckGetNotAllowed(t *testing.T) {
	h, _ := testRoutes(t, okCheck)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/check", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status %d", rec.Code)
	}
}

func TestConcurrencyIsCapped(t *testing.T) {
	var inFlight, peak atomic.Int32
	release := make(chan struct{})
	logs := &syncBuf{}
	h, err := Routes(Config{Token: token, MaxConcurrent: 2, Logger: slog.New(slog.NewJSONHandler(logs, nil)), Check: func(context.Context, string) checker.Result {
		n := inFlight.Add(1)
		for {
			p := peak.Load()
			if n <= p || peak.CompareAndSwap(p, n) {
				break
			}
		}
		<-release
		inFlight.Add(-1)
		return checker.Result{Error: checker.ErrTimeout}
	}})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); post(h, validBody(), nil) }()
	}
	time.Sleep(100 * time.Millisecond)
	close(release)
	wg.Wait()
	if peak.Load() > 2 {
		t.Fatalf("peak concurrency %d > 2", peak.Load())
	}
}

func TestCheckRequestCancelledWhileQueued(t *testing.T) {
	block := make(chan struct{})
	h, err := Routes(Config{Token: token, MaxConcurrent: 1, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), Check: func(context.Context, string) checker.Result {
		<-block
		return checker.Result{}
	}})
	if err != nil {
		t.Fatal(err)
	}
	go post(h, validBody(), nil)
	time.Sleep(50 * time.Millisecond)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	rec := post(h, validBody(), func(r *http.Request) { *r = *r.WithContext(ctx) })
	close(block)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status %d", rec.Code)
	}
}

func TestRoutesConfigValidation(t *testing.T) {
	if _, err := Routes(Config{Token: "short", Check: okCheck}); err == nil {
		t.Fatal("short token accepted")
	}
	if _, err := Routes(Config{Token: token}); err == nil {
		t.Fatal("nil check accepted")
	}
	h, err := Routes(Config{Token: token, Check: okCheck})
	if err != nil || h == nil {
		t.Fatal("defaults (logger, concurrency) not applied")
	}
}

func TestNewSetsTimeouts(t *testing.T) {
	s := New("127.0.0.1:0", http.NotFoundHandler())
	if s.ReadHeaderTimeout == 0 || s.ReadTimeout == 0 || s.WriteTimeout == 0 || s.IdleTimeout == 0 {
		t.Fatal("all timeouts must be set")
	}
	if s.MaxHeaderBytes != maxHeaderBytes {
		t.Fatal("MaxHeaderBytes not set")
	}
}

func bundledRoots(t *testing.T) *trust.Anchors {
	t.Helper()
	a, err := trust.Bundled()
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestNewWorker(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	roots := bundledRoots(t)
	if _, err := NewWorker(WorkerConfig{Addr: "127.0.0.1:0", Token: token, DNSServer: "9.9.9.9:53", Roots: roots, Logger: logger}); err != nil {
		t.Fatal(err)
	}
	bad := []WorkerConfig{
		{Addr: "127.0.0.1:0", Token: "", DNSServer: "9.9.9.9:53", Roots: roots},
		{Addr: "127.0.0.1:0", Token: token, DNSServer: "dns.example:53", Roots: roots},
		// DA-tls-checker-1/2: no trust anchors, never a silent fallback to system roots.
		{Addr: "127.0.0.1:0", Token: token, DNSServer: "9.9.9.9:53", Roots: nil},
		{Addr: "127.0.0.1:0", Token: token, DNSServer: "9.9.9.9:53", Roots: &trust.Anchors{}},
	}
	for i, c := range bad {
		c.Logger = logger
		if _, err := NewWorker(c); err == nil {
			t.Errorf("case %d accepted", i)
		}
	}
	// The worker's check goes through netguard: a private-only answer is refused end to end
	// and the response is the folded no_public_address code (no IP, no raw error).
	srv, err := NewWorker(WorkerConfig{Addr: "127.0.0.1:0", Token: token, DNSServer: "9.9.9.9:53", Logger: logger, Roots: roots,
		Resolver: staticResolver{netip.MustParseAddr("169.254.169.254")}})
	if err != nil {
		t.Fatal(err)
	}
	rec := post(srv.Handler, validBody(), nil)
	if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != `{"error":"no_public_address"}` {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
}

type staticResolver []netip.Addr

func (s staticResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return s, nil
}
