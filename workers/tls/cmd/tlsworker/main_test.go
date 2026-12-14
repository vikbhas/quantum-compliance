package main

import (
	"context"
	"io"
	"log/slog"
	"testing"
	"time"
)

func TestAddrFromEnv(t *testing.T) {
	if got := addrFromEnv(func(string) string { return "" }); got != defaultAddr {
		t.Fatalf("got %q", got)
	}
	if got := addrFromEnv(func(string) string { return "10.0.0.1:9000" }); got != "10.0.0.1:9000" {
		t.Fatalf("got %q", got)
	}
}

func TestServeShutsDownOnCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- serve(ctx, "127.0.0.1:0", slog.New(slog.NewTextHandler(io.Discard, nil))) }()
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
	err := serve(context.Background(), "256.0.0.1:bad", slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err == nil {
		t.Fatal("want error for invalid address")
	}
}
