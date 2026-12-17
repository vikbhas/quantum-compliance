// Package checker observes a single domain's public TLS configuration.
//
// It performs exactly one TLS handshake with crypto/tls from the Go standard library and
// reports facts only (Observation); grading lives in packages/shared/src/tls-grade.ts.
// It never implements cryptographic primitives and never sends application data.
package checker

import (
	"context"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/netip"
	"os"
	"reflect"
	"strconv"
	"strings"
	"time"

	"quantumready/workers/tls/internal/netguard"
	"quantumready/workers/tls/internal/trust"
)

// Plan budgets (§5.6): handshake 5 s, whole job 10 s, 256 KiB read cap.
const (
	DefaultBudget           = 10 * time.Second
	DefaultHandshakeTimeout = 5 * time.Second
	DefaultMaxReadBytes     = 256 << 10
)

// Network resolves and dials under the SSRF policy. *netguard.Guard implements it;
// tests inject a loopback fake.
type Network interface {
	Resolve(ctx context.Context, host string) (netip.AddrPort, error)
	Dial(ctx context.Context, ap netip.AddrPort) (net.Conn, error)
}

// Options configures Check. Network and Roots are required.
type Options struct {
	Network Network
	// Roots are the explicit trust anchors. Required: a nil or empty value makes Check
	// return ErrInternal before any network access. There is deliberately no fallback to
	// nil roots or x509.SystemCertPool(), which on darwin/Windows use the platform verifier
	// and fetch AIA URLs from the peer's certificate outside netguard (DA-tls-checker-1).
	Roots            *trust.Anchors
	Now              func() time.Time
	Budget           time.Duration
	HandshakeTimeout time.Duration
	MaxReadBytes     int64
	maxVersion       uint16 // tests only
}

func (o Options) withDefaults() Options {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Budget <= 0 {
		o.Budget = DefaultBudget
	}
	if o.HandshakeTimeout <= 0 {
		o.HandshakeTimeout = DefaultHandshakeTimeout
	}
	if o.MaxReadBytes <= 0 {
		o.MaxReadBytes = DefaultMaxReadBytes
	}
	if o.maxVersion == 0 {
		o.maxVersion = tls.VersionTLS13
	}
	return o
}

func fail(code ErrorCode) Result { return Result{Error: code} }

// Check resolves host once, dials the pinned address and performs one handshake.
func Check(ctx context.Context, host string, opts Options) Result {
	opts = opts.withDefaults()
	h, err := netguard.ValidateHost(host)
	if err != nil || opts.Network == nil || !opts.Roots.Usable() {
		return fail(ErrInternal)
	}
	roots := opts.Roots.Pool()
	if ctx.Err() != nil {
		return fail(ErrInternal)
	}
	ctx, cancel := context.WithTimeout(ctx, opts.Budget)
	defer cancel()

	ap, err := opts.Network.Resolve(ctx, h)
	if err != nil {
		return fail(classifyResolve(err))
	}
	raw, err := opts.Network.Dial(ctx, ap)
	if err != nil {
		return fail(classifyDial(err))
	}
	conn := newCappedConn(raw, opts.MaxReadBytes)
	// Close the TCP connection directly: not even a close_notify is sent after the handshake.
	defer raw.Close()

	hctx, hcancel := context.WithTimeout(ctx, opts.HandshakeTimeout)
	defer hcancel()
	if dl, ok := hctx.Deadline(); ok {
		_ = raw.SetDeadline(dl)
	}

	var chainValid, hostnameMatch, certSeen, clientCertRequested bool
	var rsaBits int
	cfg := &tls.Config{
		ServerName: h,
		// Verification is NOT skipped: VerifyConnection below runs x509 verification and
		// records the outcome, so invalid certificates can still be graded instead of
		// aborting the handshake. Nothing is sent over this connection afterwards.
		InsecureSkipVerify: true, // #nosec G402 -- verification runs in VerifyConnection (see above)
		MinVersion:         tls.VersionTLS10,
		MaxVersion:         opts.maxVersion,
		CurvePreferences:   curvePreferences,
		CipherSuites:       clientCipherSuites,
		VerifyConnection: func(cs tls.ConnectionState) error {
			certSeen = len(cs.PeerCertificates) > 0
			rsaBits = leafRSABits(cs)
			chainValid, hostnameMatch = verify(cs, h, roots, opts.Now())
			return nil
		},
		// Record that the server asked for a client certificate and send none (TE-4).
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			clientCertRequested = true
			return &tls.Certificate{}, nil
		},
	}
	tc := tls.Client(conn, cfg)
	if err := tc.HandshakeContext(hctx); err != nil {
		return fail(classifyHandshake(err, conn, hctx, handshakeFacts{
			certSeen: certSeen, clientCertRequested: clientCertRequested, leafRSABits: rsaBits,
		}))
	}
	cs := tc.ConnectionState()
	version := versionName(cs.Version)
	if version == "" || len(cs.PeerCertificates) == 0 {
		return fail(ErrInternal)
	}
	leaf := cs.PeerCertificates[0]
	family := "ipv4"
	if ap.Addr().Unmap().Is6() {
		family = "ipv6"
	}
	return Result{Observation: &Observation{
		TLSVersion:     version,
		CipherSuite:    cipherSuiteName(cs.CipherSuite),
		KexGroup:       kexGroupName(cs.CurveID),
		KexGroupID:     int(cs.CurveID),
		X25519MLKEM768: cs.CurveID == tls.X25519MLKEM768,
		Cert: Cert{
			PublicKeyAlgorithm: publicKeyAlgorithmName(leaf.PublicKeyAlgorithm),
			KeySizeBits:        keySizeBits(leaf),
			SignatureAlgorithm: signatureAlgorithmName(leaf.SignatureAlgorithm),
			NotBefore:          leaf.NotBefore.UTC().Format(time.RFC3339),
			NotAfter:           leaf.NotAfter.UTC().Format(time.RFC3339),
			ChainValid:         chainValid,
			HostnameMatch:      hostnameMatch,
		},
		ResolvedFamily: family,
	}}
}

// verify checks the chain against the explicit roots and the hostname separately. A nil
// pool is never passed to Verify (it would select the platform verifier).
func verify(cs tls.ConnectionState, host string, roots *x509.CertPool, now time.Time) (chainValid, hostnameMatch bool) {
	if len(cs.PeerCertificates) == 0 || roots == nil {
		return false, false
	}
	leaf := cs.PeerCertificates[0]
	inter := x509.NewCertPool()
	for _, c := range cs.PeerCertificates[1:] {
		inter.AddCert(c)
	}
	_, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, CurrentTime: now})
	return err == nil, leaf.VerifyHostname(host) == nil
}

func isTimeout(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func classifyResolve(err error) ErrorCode {
	switch {
	case errors.Is(err, netguard.ErrForbiddenAddress):
		return ErrNoPublicAddress
	case isTimeout(err):
		return ErrTimeout
	case errors.Is(err, netguard.ErrDNS):
		return ErrDNSFailed
	}
	return ErrInternal
}

func classifyDial(err error) ErrorCode {
	switch {
	case errors.Is(err, netguard.ErrForbiddenAddress):
		return ErrNoPublicAddress
	case isTimeout(err):
		return ErrTimeout
	case errors.Is(err, context.Canceled):
		return ErrInternal
	}
	return ErrConnectFailed
}

// handshakeFacts are what the client learned before a handshake failed.
type handshakeFacts struct {
	certSeen            bool
	clientCertRequested bool
	// leafRSABits is the RSA modulus size of the leaf certificate seen in VerifyConnection,
	// or 0 if no leaf was seen or its key is not RSA (SEC-tls-checker-27).
	leafRSABits int
}

// leafRSABits returns the modulus size of the leaf's RSA public key, or 0 for no leaf or a
// non-RSA key. It only reads the parsed certificate; nothing is computed with the key.
func leafRSABits(cs tls.ConnectionState) int {
	if len(cs.PeerCertificates) == 0 {
		return 0
	}
	if pub, ok := cs.PeerCertificates[0].PublicKey.(*rsa.PublicKey); ok && pub != nil && pub.N != nil {
		return pub.N.BitLen()
	}
	return 0
}

// TLS alert descriptions that mean the server refused the parameters offered
// (RFC 8446 §6.2): handshake_failure, protocol_version, insufficient_security.
var parameterAlerts = map[uint8]bool{40: true, 70: true, 71: true}

// peerAlert returns the description of a fatal alert sent by the peer. crypto/tls reports a
// peer alert (plaintext or encrypted TLS 1.3) as *net.OpError{Op: "remote error", Err: alert}
// where alert is an unexported uint8 type, so errors.As(&tls.AlertError) never matches it
// (verified on go1.27.5). The description is read from Err by its uint8 kind.
func peerAlert(err error) (uint8, bool) {
	var oe *net.OpError
	if !errors.As(err, &oe) || oe.Op != "remote error" || oe.Err == nil {
		return 0, false
	}
	if v := reflect.ValueOf(oe.Err); v.Kind() == reflect.Uint8 {
		return uint8(v.Uint()), true
	}
	return 0, false
}

// minRSABits is the smallest RSA key crypto/tls accepts by default (Go 1.24+); a smaller
// leaf key makes our client abort after it has seen the certificate.
const minRSABits = 1024

const unsupportedVersionPrefix = "tls: server selected unsupported protocol version "

// serverVersionBelowTLS10 reports whether our client aborted because the server selected a
// protocol version below TLS 1.0 (e.g. SSL 3.0): an observed legacy server.
func serverVersionBelowTLS10(err error) bool {
	if err == nil {
		return false
	}
	hex, ok := strings.CutPrefix(err.Error(), unsupportedVersionPrefix)
	if !ok {
		return false
	}
	v, perr := strconv.ParseUint(hex, 16, 16)
	return perr == nil && v < tls.VersionTLS10
}

// classifyHandshake maps a failed handshake to an outcome code. F (graded) is given only for
// positively observed facts (DA-tls-checker-9). Order matters:
//  1. read cap exceeded, or crypto/tls refused a
//     certificate message above 262144 bytes    -> not_tls (cert-chain bomb, graded F)
//  2. timeout or context done                   -> timeout (ungraded)
//     2a. leaf seen with an RSA key < 1024 bits    -> cert_key_too_small (graded F weak_key,
//     SEC-tls-checker-27). Keyed on the fact recorded in VerifyConnection, never on error
//     text. It must stay above rule 3: in TLS 1.2 our client answers a CertificateRequest
//     before RSA key transport fails on the small key (DA-tls-checker-14).
//  3. client certificate requested              -> client_cert_required (ungraded, TE-4)
//  4. ClientHello sent, 0 bytes back            -> closed_after_hello (ungraded, TE-3/DA-5)
//  5. first bytes are not a TLS record header   -> not_tls (graded F)
//  6. peer alert 40/70/71 before the certificate -> no_common_params (graded F)
//  7. server selected a version below TLS 1.0   -> no_common_params (graded F)
//  8. anything else                             -> handshake_aborted (ungraded)
func classifyHandshake(err error, conn *cappedConn, ctx context.Context, f handshakeFacts) ErrorCode {
	switch {
	case conn.exceeded.Load() || isOversizedHandshakeMessage(err):
		return ErrNotTLS
	case isTimeout(err) || ctx.Err() != nil:
		return ErrTimeout
	case f.certSeen && f.leafRSABits > 0 && f.leafRSABits < minRSABits:
		return ErrCertKeyTooSmall
	case f.clientCertRequested:
		return ErrClientCertRequired
	case conn.written.Load() > 0 && conn.bytesRead() == 0:
		return ErrClosedAfterHello
	case !conn.looksLikeTLSRecord():
		return ErrNotTLS
	case !f.certSeen && isParameterAlert(err):
		return ErrNoCommonParams
	case serverVersionBelowTLS10(err):
		return ErrNoCommonParams
	}
	return ErrHandshakeAborted
}

// oversizedCertificateMessage is the error crypto/tls returns when a Certificate message
// declares more than maxHandshakeCertificateMsg (262144 bytes, equal to DefaultMaxReadBytes).
const oversizedCertificateMessage = " exceeds maximum of 262144 bytes"

// isOversizedHandshakeMessage reports whether crypto/tls refused a handshake message above
// its 262144-byte certificate-message limit. The server positively sent a certificate chain
// that large, so this is the cert-chain-bomb outcome of rule 1: crypto/tls rejects the length
// header before our equal read cap is reached. The 65536-byte limit crypto/tls applies to
// every other handshake message is a client limit, not a fact about the server, so it is not
// matched and falls through to handshake_aborted (TE-tls-checker-r3-2, PCR-16 narrowed).
func isOversizedHandshakeMessage(err error) bool {
	if err == nil {
		return false
	}
	m := err.Error()
	return strings.HasPrefix(m, "tls: handshake message of length ") && strings.HasSuffix(m, oversizedCertificateMessage)
}

func isParameterAlert(err error) bool {
	d, ok := peerAlert(err)
	return ok && parameterAlerts[d]
}
