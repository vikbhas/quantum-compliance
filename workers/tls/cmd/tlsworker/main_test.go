package main

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"quantumready/workers/tls/internal/trust"
)

const tok = "test-token-0123456789abcdef0123456789abcdef"

func env(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func discard() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func TestLoadConfigDefaults(t *testing.T) {
	cfg, err := loadConfig(env(map[string]string{"TLS_WORKER_TOKEN": tok}), discard())
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Addr != defaultAddr || cfg.DNSServer != defaultDNS || cfg.Token != tok || cfg.ExtraDeny != nil {
		t.Fatalf("%+v", cfg)
	}
}

func TestLoadConfigOverrides(t *testing.T) {
	cfg, err := loadConfig(env(map[string]string{
		"TLS_WORKER_TOKEN": tok, "TLS_WORKER_ADDR": "10.0.0.1:9000", "TLS_WORKER_DNS": "1.1.1.1:53",
		"TLS_WORKER_DENY_CIDRS": "10.20.0.0/16,fd12::/16",
	}), discard())
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Addr != "10.0.0.1:9000" || cfg.DNSServer != "1.1.1.1:53" || len(cfg.ExtraDeny) != 2 {
		t.Fatalf("%+v", cfg)
	}
}

// SEC-scaffold-9: the worker refuses to start without a strong token, on any address.
func TestLoadConfigRequiresToken(t *testing.T) {
	for _, m := range []map[string]string{
		{},
		{"TLS_WORKER_TOKEN": "short"},
		{"TLS_WORKER_TOKEN": "", "TLS_WORKER_ADDR": "0.0.0.0:8081"},
	} {
		if _, err := loadConfig(env(m), discard()); err == nil || !strings.Contains(err.Error(), "TLS_WORKER_TOKEN") {
			t.Fatalf("%v: err = %v", m, err)
		}
	}
}

func TestLoadConfigRejectsBadValues(t *testing.T) {
	for _, m := range []map[string]string{
		{"TLS_WORKER_TOKEN": tok, "TLS_WORKER_DENY_CIDRS": "nope"},
		{"TLS_WORKER_TOKEN": tok, "TLS_WORKER_DNS": "dns.google:53"},
	} {
		if _, err := loadConfig(env(m), discard()); err == nil {
			t.Fatalf("%v accepted", m)
		}
	}
}

func TestServeShutsDownOnCancel(t *testing.T) {
	cfg, err := loadConfig(env(map[string]string{"TLS_WORKER_TOKEN": tok, "TLS_WORKER_ADDR": "127.0.0.1:0"}), discard())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- serve(ctx, cfg, discard()) }()
	time.Sleep(50 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("serve: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("serve did not shut down")
	}
}

func TestServeReturnsListenError(t *testing.T) {
	cfg, err := loadConfig(env(map[string]string{"TLS_WORKER_TOKEN": tok, "TLS_WORKER_ADDR": "256.0.0.1:bad"}), discard())
	if err != nil {
		t.Fatal(err)
	}
	if err := serve(context.Background(), cfg, discard()); err == nil {
		t.Fatal("want error for invalid address")
	}
}

func TestServeRejectsInvalidConfig(t *testing.T) {
	cfg, _ := loadConfig(env(map[string]string{"TLS_WORKER_TOKEN": tok}), discard())
	cfg.Token = ""
	if err := serve(context.Background(), cfg, discard()); err == nil {
		t.Fatal("want error")
	}
}

// DA-tls-checker-1/2: the worker always loads explicit trust anchors (embedded pinned
// bundle by default) and refuses to start if an operator bundle is missing, empty or bad.
func TestLoadConfigTrustAnchors(t *testing.T) {
	cfg, err := loadConfig(env(map[string]string{"TLS_WORKER_TOKEN": tok}), discard())
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Roots.Len() != trust.BundledCount {
		t.Fatalf("default roots = %d, want bundled %d", cfg.Roots.Len(), trust.BundledCount)
	}
	dir := t.TempDir()
	empty := filepath.Join(dir, "empty.pem")
	garbage := filepath.Join(dir, "garbage.pem")
	_ = os.WriteFile(empty, nil, 0o600)
	_ = os.WriteFile(garbage, []byte("-----BEGIN CERTIFICATE-----\nnope\n-----END CERTIFICATE-----\n"), 0o600)
	for name, path := range map[string]string{
		"missing": filepath.Join(dir, "missing.pem"), "empty": empty, "garbage": garbage, "relative": "roots.pem",
	} {
		_, err := loadConfig(env(map[string]string{"TLS_WORKER_TOKEN": tok, "TLS_WORKER_CA_BUNDLE": path}), discard())
		if err == nil || !strings.Contains(err.Error(), "TLS_WORKER_CA_BUNDLE") {
			t.Errorf("%s bundle: err = %v", name, err)
		}
	}
	valid := filepath.Join(dir, "valid.pem")
	b, _ := os.ReadFile("../../internal/trust/mozilla-roots.pem")
	_ = os.WriteFile(valid, b, 0o600)
	cfg, err = loadConfig(env(map[string]string{"TLS_WORKER_TOKEN": tok, "TLS_WORKER_CA_BUNDLE": valid}), discard())
	if err != nil || cfg.Roots.Len() != trust.BundledCount {
		t.Fatalf("valid bundle: %v", err)
	}
}
