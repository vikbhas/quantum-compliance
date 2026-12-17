// Command tlsworker serves the TLS checker over HTTP for the job queue consumer.
//
// Environment:
//
//	TLS_WORKER_TOKEN       required, >= 32 chars; callers send "Authorization: Bearer <token>"
//	TLS_WORKER_ADDR        listen address, default 127.0.0.1:8081 (loopback)
//	TLS_WORKER_DNS         public recursive resolver ip:port, default 9.9.9.9:53
//	TLS_WORKER_DENY_CIDRS  extra comma-separated CIDRs to deny (cannot remove built-ins)
//	TLS_WORKER_CA_BUNDLE   optional absolute path to a PEM root bundle; default is the pinned
//	                       Mozilla bundle embedded in the binary. The worker refuses to start
//	                       if the bundle is missing, empty or unparsable (never system roots).
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"quantumready/workers/tls/internal/netguard"
	"quantumready/workers/tls/internal/server"
	"quantumready/workers/tls/internal/trust"
)

const (
	// defaultAddr binds to loopback; set TLS_WORKER_ADDR to expose it on a private network.
	defaultAddr = "127.0.0.1:8081"
	defaultDNS  = "9.9.9.9:53"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	cfg, err := loadConfig(os.Getenv, logger)
	if err != nil {
		logger.Error("invalid configuration", "err", err)
		os.Exit(1)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := serve(ctx, cfg, logger); err != nil {
		logger.Error("worker stopped", "err", err)
		os.Exit(1)
	}
}

func loadConfig(getenv func(string) string, logger *slog.Logger) (server.WorkerConfig, error) {
	cfg := server.WorkerConfig{
		Addr:      getenv("TLS_WORKER_ADDR"),
		Token:     getenv("TLS_WORKER_TOKEN"),
		DNSServer: getenv("TLS_WORKER_DNS"),
		Logger:    logger,
	}
	if cfg.Addr == "" {
		cfg.Addr = defaultAddr
	}
	if cfg.DNSServer == "" {
		cfg.DNSServer = defaultDNS
	}
	if err := server.ValidateToken(cfg.Token); err != nil {
		return cfg, err
	}
	if _, err := netguard.NewDNSResolver(cfg.DNSServer); err != nil {
		return cfg, err
	}
	deny, err := netguard.ParseCIDRs(getenv("TLS_WORKER_DENY_CIDRS"))
	if err != nil {
		return cfg, err
	}
	cfg.ExtraDeny = deny
	roots, err := trust.Load(getenv("TLS_WORKER_CA_BUNDLE"))
	if err != nil {
		return cfg, fmt.Errorf("TLS_WORKER_CA_BUNDLE: %w", err)
	}
	cfg.Roots = roots
	logger.Info("trust anchors loaded", "roots", roots.Len(), "custom", getenv("TLS_WORKER_CA_BUNDLE") != "")
	return cfg, nil
}

func serve(ctx context.Context, cfg server.WorkerConfig, logger *slog.Logger) error {
	srv, err := server.NewWorker(cfg)
	if err != nil {
		return err
	}
	errc := make(chan error, 1)
	go func() {
		logger.Info("listening", "addr", cfg.Addr)
		errc <- srv.ListenAndServe()
	}()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		return err
	}
	if err := <-errc; !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
