// Package server is the HTTP front of the TLS worker. It is meant to be reachable only
// from the job queue consumer on loopback / a private network, never the internet.
// Every /v1/check call must carry the shared bearer token (SEC-scaffold-9).
package server

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"quantumready/workers/tls/internal/checker"
	"quantumready/workers/tls/internal/netguard"
	"quantumready/workers/tls/internal/trust"
)

// Timeouts are deliberately tight: the worker never streams large bodies.
const (
	readHeaderTimeout = 5 * time.Second
	readTimeout       = 10 * time.Second
	writeTimeout      = 30 * time.Second
	idleTimeout       = 60 * time.Second
	maxHeaderBytes    = 16 << 10
	maxCheckBody      = 1 << 10
	// MinTokenLen is the minimum bearer token length (generate with e.g. `openssl rand -hex 32`).
	MinTokenLen = 32
	// DefaultMaxConcurrent mirrors the consumer concurrency (plan §5.7).
	DefaultMaxConcurrent = 8
)

var uuidRe = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// CheckFunc runs one check for an already validated host.
type CheckFunc func(ctx context.Context, host string) checker.Result

// Config configures Routes.
type Config struct {
	Token         string
	Check         CheckFunc
	Logger        *slog.Logger
	MaxConcurrent int
}

// ValidateToken enforces the minimum token length.
func ValidateToken(token string) error {
	if len(token) < MinTokenLen {
		return fmt.Errorf("server: TLS_WORKER_TOKEN must be at least %d characters", MinTokenLen)
	}
	return nil
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

type apiError struct {
	Error string `json:"error"`
}

// Routes returns the worker's HTTP handler.
func Routes(cfg Config) (http.Handler, error) {
	if err := ValidateToken(cfg.Token); err != nil {
		return nil, err
	}
	if cfg.Check == nil {
		return nil, errors.New("server: Check is required")
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.NewJSONHandler(io.Discard, nil))
	}
	if cfg.MaxConcurrent <= 0 {
		cfg.MaxConcurrent = DefaultMaxConcurrent
	}
	want := sha256.Sum256([]byte(cfg.Token))
	slots := make(chan struct{}, cfg.MaxConcurrent)

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	mux.HandleFunc("POST /v1/check", func(w http.ResponseWriter, r *http.Request) {
		// Compare SHA-256 digests in constant time so neither content nor length leaks.
		got, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		gotSum := sha256.Sum256([]byte(got))
		if !ok || subtle.ConstantTimeCompare(gotSum[:], want[:]) != 1 {
			writeJSON(w, http.StatusUnauthorized, apiError{"unauthorized"})
			return
		}
		if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != "application/json" {
			writeJSON(w, http.StatusUnsupportedMediaType, apiError{"unsupported_media_type"})
			return
		}
		var req struct {
			CheckID string `json:"checkId"`
			Host    string `json:"host"`
		}
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxCheckBody))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil {
			var tooLarge *http.MaxBytesError
			if errors.As(err, &tooLarge) {
				writeJSON(w, http.StatusRequestEntityTooLarge, apiError{"too_large"})
				return
			}
			writeJSON(w, http.StatusBadRequest, apiError{"bad_request"})
			return
		}
		if dec.More() {
			writeJSON(w, http.StatusBadRequest, apiError{"bad_request"})
			return
		}
		host, err := netguard.ValidateHost(req.Host)
		if err != nil || !uuidRe.MatchString(req.CheckID) {
			writeJSON(w, http.StatusBadRequest, apiError{"bad_request"})
			return
		}
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		case <-r.Context().Done():
			writeJSON(w, http.StatusServiceUnavailable, apiError{"busy"})
			return
		}
		start := time.Now()
		res := cfg.Check(r.Context(), host)
		outcome := "ok"
		if res.Error != "" {
			outcome = string(res.Error)
		}
		// I3: no caller IP, no headers, no raw errors. Host may be personal data (14-day log retention).
		cfg.Logger.Info("check", "checkId", req.CheckID, "host", host, "outcome", outcome,
			"durationMs", time.Since(start).Milliseconds())
		writeJSON(w, http.StatusOK, res)
	})
	return http.MaxBytesHandler(mux, 1<<20), nil
}

// New returns an http.Server with safe timeouts and size limits.
func New(addr string, h http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           h,
		ReadHeaderTimeout: readHeaderTimeout,
		ReadTimeout:       readTimeout,
		WriteTimeout:      writeTimeout,
		IdleTimeout:       idleTimeout,
		MaxHeaderBytes:    maxHeaderBytes,
	}
}

// WorkerConfig wires netguard + checker + routes into a server.
type WorkerConfig struct {
	Addr      string
	Token     string
	DNSServer string // public recursive resolver, ip:port (TLS_WORKER_DNS)
	ExtraDeny []netip.Prefix
	Roots     *trust.Anchors    // required, non-empty (pinned bundle; never nil or system roots)
	Resolver  netguard.Resolver // nil: resolver for DNSServer (tests inject a fake)
	Logger    *slog.Logger
}

// NewWorker returns the production worker server: auth, SSRF guard, one handshake per call.
func NewWorker(cfg WorkerConfig) (*http.Server, error) {
	if !cfg.Roots.Usable() {
		return nil, fmt.Errorf("server: trust anchors are required: %w", trust.ErrNoAnchors)
	}
	resolver := cfg.Resolver
	if r, err := netguard.NewDNSResolver(cfg.DNSServer); err != nil {
		return nil, err
	} else if resolver == nil {
		resolver = r
	}
	guard := netguard.New(netguard.Config{Resolver: resolver, ExtraDeny: cfg.ExtraDeny})
	h, err := Routes(Config{
		Token:  cfg.Token,
		Logger: cfg.Logger,
		Check: func(ctx context.Context, host string) checker.Result {
			return checker.Check(ctx, host, checker.Options{Network: guard, Roots: cfg.Roots})
		},
	})
	if err != nil {
		return nil, err
	}
	return New(cfg.Addr, h), nil
}
