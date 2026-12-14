// Package checker grades a single domain's public TLS configuration.
//
// It only observes what a normal TLS handshake reveals. It never implements
// cryptographic primitives; it uses crypto/tls from the Go standard library.
// The grading logic is built in the tls-checker feature (docs/plans/tls-checker.md).
package checker

import (
	"context"
	"errors"
)

// ErrNotImplemented is returned until the tls-checker feature lands.
var ErrNotImplemented = errors.New("checker: not implemented")

// Result is the outcome of checking one host. Field names mirror
// packages/shared ScanResult/Finding so the web app can validate it with zod.
type Result struct {
	Host string `json:"host"`
	Port int    `json:"port"`
}

// Check grades host. Not implemented yet.
func Check(ctx context.Context, host string) (Result, error) {
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	return Result{}, ErrNotImplemented
}
