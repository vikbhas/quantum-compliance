// Command tlsworker serves the TLS checker over HTTP for the job queue.
package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"quantumready/workers/tls/internal/server"
)

// defaultAddr binds to loopback; set TLS_WORKER_ADDR to expose it on a private network.
const defaultAddr = "127.0.0.1:8081"

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := serve(ctx, addrFromEnv(os.Getenv), logger); err != nil {
		logger.Error("worker stopped", "err", err)
		os.Exit(1)
	}
}

func addrFromEnv(getenv func(string) string) string {
	if a := getenv("TLS_WORKER_ADDR"); a != "" {
		return a
	}
	return defaultAddr
}

func serve(ctx context.Context, addr string, logger *slog.Logger) error {
	srv := server.New(addr)
	errc := make(chan error, 1)
	go func() {
		logger.Info("listening", "addr", addr)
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
