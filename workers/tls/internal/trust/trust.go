// Package trust holds the explicit trust anchors the TLS checker verifies certificates
// against (round-1 fix 1, DA-tls-checker-1/2).
//
// Verification must never use nil roots or x509.SystemCertPool(): on darwin and Windows
// those delegate to the platform verifier, which fetches AIA/OCSP URLs named in the
// attacker's certificate over HTTP, outside netguard. An Anchors value can only be built
// from PEM or parsed certificates into a fresh x509.NewCertPool(), so the checker can
// require one at the type level and Go's pure verifier (no network) is always used.
//
// The default anchors are a pinned copy of the Mozilla root store (mozilla-roots.pem,
// embedded at build time). Provenance and the update process: docs/adr/0002-tls-checker.md §1.
package trust

import (
	"bytes"
	"crypto/x509"
	_ "embed"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

//go:embed mozilla-roots.pem
var bundled []byte

// Provenance of mozilla-roots.pem. Change all three together with ADR 0002 §1.
const (
	// BundledSource is where the embedded bundle came from (regenerate with update-roots.sh).
	BundledSource = "Mozilla NSS root store built into Node.js v22.23.5 (tls.rootCertificates)"
	// BundledSHA256 pins the exact bytes of mozilla-roots.pem.
	BundledSHA256 = "c2929361a5be0afcf231461fa8b4b00e4454d49cfea9592c12089d8efdc8c64f"
	// BundledCount is the number of root certificates in the bundle.
	BundledCount = 116
)

// maxBundleBytes bounds an operator-supplied bundle (the Mozilla store is ~200 KiB).
const maxBundleBytes = 4 << 20

// ErrNoAnchors means a bundle was missing, empty or unparsable.
var ErrNoAnchors = errors.New("trust: no usable trust anchors")

// Anchors is a non-empty set of root certificates in a pool built with x509.NewCertPool().
// The zero value and nil are not usable.
type Anchors struct {
	pool *x509.CertPool
	n    int
}

// Pool returns the verification pool, or nil for a nil/zero Anchors. Treat it as read-only.
func (a *Anchors) Pool() *x509.CertPool {
	if a == nil || a.n == 0 {
		return nil
	}
	return a.pool
}

// Len is the number of root certificates.
func (a *Anchors) Len() int {
	if a == nil {
		return 0
	}
	return a.n
}

// Usable reports whether a holds at least one root.
func (a *Anchors) Usable() bool { return a.Pool() != nil }

// FromCerts builds anchors from parsed certificates. At least one non-nil certificate is required.
func FromCerts(certs ...*x509.Certificate) (*Anchors, error) {
	pool := x509.NewCertPool()
	for _, c := range certs {
		if c == nil {
			return nil, fmt.Errorf("%w: nil certificate", ErrNoAnchors)
		}
		pool.AddCert(c)
	}
	if len(certs) == 0 {
		return nil, ErrNoAnchors
	}
	return &Anchors{pool: pool, n: len(certs)}, nil
}

// FromPEM parses a PEM bundle strictly: every block must be a CERTIFICATE that parses,
// nothing but whitespace may follow the last block, and at least one certificate is required.
func FromPEM(b []byte) (*Anchors, error) {
	var certs []*x509.Certificate
	rest := b
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("%w: unexpected PEM block %q", ErrNoAnchors, block.Type)
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%w: certificate %d: %w", ErrNoAnchors, len(certs)+1, err)
		}
		certs = append(certs, c)
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, fmt.Errorf("%w: trailing data after the last certificate", ErrNoAnchors)
	}
	return FromCerts(certs...)
}

// Bundled returns the pinned, embedded Mozilla root store.
func Bundled() (*Anchors, error) {
	return FromPEM(bundled)
}

// LoadFile reads an operator-supplied PEM bundle (TLS_WORKER_CA_BUNDLE). The path must be
// absolute; a missing, oversized, empty or unparsable file is an error.
func LoadFile(path string) (*Anchors, error) {
	if !filepath.IsAbs(path) {
		return nil, fmt.Errorf("%w: bundle path must be absolute", ErrNoAnchors)
	}
	f, err := os.Open(path) // #nosec G304 -- operator-configured path, validated as absolute
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrNoAnchors, err)
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxBundleBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrNoAnchors, err)
	}
	if len(b) > maxBundleBytes {
		return nil, fmt.Errorf("%w: bundle larger than %d bytes", ErrNoAnchors, maxBundleBytes)
	}
	return FromPEM(b)
}

// Load returns the anchors for a binary: the file at path when set, else the embedded bundle.
func Load(path string) (*Anchors, error) {
	if path == "" {
		return Bundled()
	}
	return LoadFile(path)
}
