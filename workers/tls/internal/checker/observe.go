package checker

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"strings"
	"sync"
	"sync/atomic"
)

// Observation is the facts of one handshake. JSON field names and every string value
// mirror TlsObservationSchema in packages/shared/src/tls-check.ts. There is deliberately
// no free-text field (no subject, issuer, SAN, IP or raw error).
type Observation struct {
	TLSVersion     string `json:"tlsVersion"`
	CipherSuite    string `json:"cipherSuite"`
	KexGroup       string `json:"kexGroup"`
	KexGroupID     int    `json:"kexGroupId"`
	X25519MLKEM768 bool   `json:"x25519mlkem768"`
	Cert           Cert   `json:"cert"`
	ResolvedFamily string `json:"resolvedFamily"`
}

// Cert describes the leaf certificate.
type Cert struct {
	PublicKeyAlgorithm string `json:"publicKeyAlgorithm"`
	KeySizeBits        int    `json:"keySizeBits"`
	SignatureAlgorithm string `json:"signatureAlgorithm"`
	NotBefore          string `json:"notBefore"`
	NotAfter           string `json:"notAfter"`
	ChainValid         bool   `json:"chainValid"`
	HostnameMatch      bool   `json:"hostnameMatch"`
}

// ErrorCode is a machine-readable failure (TlsErrorCodeSchema).
type ErrorCode string

const (
	ErrDNSFailed       ErrorCode = "dns_failed"
	ErrNoPublicAddress ErrorCode = "no_public_address"
	ErrConnectFailed   ErrorCode = "connect_failed"
	ErrTimeout         ErrorCode = "timeout"
	// ErrNotTLS: the first bytes read were not a TLS record header, or the read cap (or
	// crypto/tls's handshake-message size cap) was hit. Graded F.
	ErrNotTLS   ErrorCode = "not_tls"
	ErrInternal ErrorCode = "internal"
	// ErrClosedAfterHello: the ClientHello was sent and the peer closed or reset the
	// connection before sending a single byte. Ungraded: it can be a temporary failure or a
	// server/middlebox that cannot handle a large (post-quantum) ClientHello (TE-3/DA-5).
	ErrClosedAfterHello ErrorCode = "closed_after_hello"
	// ErrNoCommonParams: the server answered with a handshake_failure, protocol_version or
	// insufficient_security alert before sending its certificate, or selected a version below
	// TLS 1.0, i.e. it refused every protocol version, cipher suite and key exchange offered.
	// Graded F.
	ErrNoCommonParams ErrorCode = "no_common_params"
	// ErrClientCertRequired: the server requested a client certificate and the handshake then
	// failed (mutual TLS). Ungraded: the handshake could not be completed (TE-4, RED-13).
	ErrClientCertRequired ErrorCode = "client_cert_required"
	// ErrCertKeyTooSmall: the server's leaf certificate was received and has an RSA key
	// under 1024 bits, which standard clients (crypto/tls) refuse to use, so the handshake
	// could not complete. Positively observed in VerifyConnection; graded F, weak_key
	// (SEC-tls-checker-27).
	ErrCertKeyTooSmall ErrorCode = "cert_key_too_small"
	// ErrHandshakeAborted: the server answered with TLS but the handshake did not complete
	// for a reason that is not a positively observed weakness: another alert, any alert after
	// the certificate, a drop after valid TLS bytes, or a certificate/message a standard
	// client could not process. Ungraded (DA-tls-checker-9).
	ErrHandshakeAborted ErrorCode = "handshake_aborted"
)

// allErrorCodes lists every ErrorCode (kept in sync with TlsErrorCodeSchema by a test).
var allErrorCodes = []ErrorCode{
	ErrDNSFailed, ErrNoPublicAddress, ErrConnectFailed, ErrTimeout, ErrNotTLS, ErrInternal,
	ErrClosedAfterHello, ErrNoCommonParams, ErrClientCertRequired, ErrHandshakeAborted,
	ErrCertKeyTooSmall,
}

// Result is exactly one of Observation or Error (the worker's response body).
type Result struct {
	Observation *Observation `json:"observation,omitempty"`
	Error       ErrorCode    `json:"error,omitempty"`
}

// curveMLKEM1024 is pure ML-KEM-1024 (tls.MLKEM1024, go1.27 API; the module language is go1.26).
const curveMLKEM1024 tls.CurveID = 514

// curvePreferences offers every ML-KEM hybrid first so the server's choice reveals PQ
// support, then pure ML-KEM-1024 (TE-2), then the classical groups. All IDs exist in the
// pinned toolchain (go1.27.5).
var curvePreferences = []tls.CurveID{
	tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024, curveMLKEM1024,
	tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521,
}

// clientCipherSuites is every suite crypto/tls implements, secure and insecure, except RC4
// (TE-1, judge ruling round 1). This is configuration of the standard library, not a
// primitive. It lets one ClientHello reach legacy servers that only offer RSA key transport
// or 3DES, so they are observed and graded instead of reported as "not TLS". crypto/tls
// orders insecure suites last, so a server that honours the client's order is unaffected.
// TLS 1.3 suites are not configurable and are always offered.
var clientCipherSuites = func() []uint16 {
	var ids []uint16
	for _, s := range append(tls.CipherSuites(), tls.InsecureCipherSuites()...) {
		if strings.Contains(s.Name, "RC4") {
			continue
		}
		ids = append(ids, s.ID)
	}
	return ids
}()

var kexGroups = map[tls.CurveID]string{
	tls.X25519MLKEM768:     "X25519MLKEM768",
	tls.SecP256r1MLKEM768:  "SecP256r1MLKEM768",
	tls.SecP384r1MLKEM1024: "SecP384r1MLKEM1024",
	curveMLKEM1024:         "MLKEM1024",
	tls.X25519:             "X25519",
	tls.CurveP256:          "P-256",
	tls.CurveP384:          "P-384",
	tls.CurveP521:          "P-521",
	0:                      "none",
}

func kexGroupNames() []string {
	out := []string{"unknown"}
	for _, v := range kexGroups {
		out = append(out, v)
	}
	return out
}

func kexGroupName(id tls.CurveID) string {
	if n, ok := kexGroups[id]; ok {
		return n
	}
	return "unknown"
}

func versionName(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "1.0"
	case tls.VersionTLS11:
		return "1.1"
	case tls.VersionTLS12:
		return "1.2"
	case tls.VersionTLS13:
		return "1.3"
	}
	return ""
}

var knownSuites = func() map[uint16]string {
	m := map[uint16]string{}
	for _, s := range tls.CipherSuites() {
		m[s.ID] = s.Name
	}
	for _, s := range tls.InsecureCipherSuites() {
		m[s.ID] = s.Name
	}
	return m
}()

func cipherSuiteName(id uint16) string {
	if n, ok := knownSuites[id]; ok {
		return n
	}
	return "unknown"
}

func publicKeyAlgorithmName(a x509.PublicKeyAlgorithm) string {
	switch a {
	case x509.RSA:
		return "RSA"
	case x509.ECDSA:
		return "ECDSA"
	case x509.Ed25519:
		return "Ed25519"
	}
	// x509.MLDSA is go1.27 API and the module language is go1.26, so match by name.
	if a.String() == "ML-DSA" {
		return "ML-DSA"
	}
	return "unknown"
}

var signatureAlgorithms = map[x509.SignatureAlgorithm]string{
	x509.MD2WithRSA:       "MD2-RSA",
	x509.MD5WithRSA:       "MD5-RSA",
	x509.SHA1WithRSA:      "SHA1-RSA",
	x509.SHA256WithRSA:    "SHA256-RSA",
	x509.SHA384WithRSA:    "SHA384-RSA",
	x509.SHA512WithRSA:    "SHA512-RSA",
	x509.DSAWithSHA1:      "DSA-SHA1",
	x509.DSAWithSHA256:    "DSA-SHA256",
	x509.ECDSAWithSHA1:    "ECDSA-SHA1",
	x509.ECDSAWithSHA256:  "ECDSA-SHA256",
	x509.ECDSAWithSHA384:  "ECDSA-SHA384",
	x509.ECDSAWithSHA512:  "ECDSA-SHA512",
	x509.SHA256WithRSAPSS: "SHA256-RSAPSS",
	x509.SHA384WithRSAPSS: "SHA384-RSAPSS",
	x509.SHA512WithRSAPSS: "SHA512-RSAPSS",
	x509.PureEd25519:      "Ed25519",
}

// mldsaSignatures are matched by String() because x509.MLDSA* constants are go1.27 API
// and the module language version is go1.26.
var mldsaSignatures = map[string]bool{"ML-DSA-44": true, "ML-DSA-65": true, "ML-DSA-87": true}

func signatureAlgorithmNames() []string {
	out := []string{"unknown", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"}
	for _, v := range signatureAlgorithms {
		out = append(out, v)
	}
	return out
}

func signatureAlgorithmName(a x509.SignatureAlgorithm) string {
	if n, ok := signatureAlgorithms[a]; ok {
		return n
	}
	if s := a.String(); mldsaSignatures[s] {
		return s
	}
	return "unknown"
}

// keySizeBits reads the key size from parsed public key metadata only.
func keySizeBits(c *x509.Certificate) int {
	switch k := c.PublicKey.(type) {
	case *rsa.PublicKey:
		return k.N.BitLen()
	case *ecdsa.PublicKey:
		return k.Curve.Params().BitSize
	case ed25519.PublicKey:
		return 256
	}
	return 0
}

var errReadCap = errors.New("checker: read cap exceeded")

// cappedConn fails reads once more than max bytes have been read (cert-chain bomb, D2).
// It also counts bytes written and read, so a peer that closes after the ClientHello
// without answering can be told apart from one that answered with non-TLS bytes (TE-3),
// and it keeps the first 3 bytes read (no other parsing) so a non-TLS answer can be told
// apart from a TLS server that aborted (DA-tls-checker-9).
type cappedConn struct {
	net.Conn
	max       int64
	remaining atomic.Int64
	written   atomic.Int64
	exceeded  atomic.Bool

	mu     sync.Mutex
	first  [3]byte
	nfirst int
}

// looksLikeTLSRecord reports whether the bytes read so far are consistent with a TLS record
// header: content type 0x14-0x17 (change_cipher_spec, alert, handshake, application_data)
// and major version 0x03. Fewer than 3 bytes are judged on what is there; no bytes is true.
func (c *cappedConn) looksLikeTLSRecord() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.nfirst >= 1 && (c.first[0] < 0x14 || c.first[0] > 0x17) {
		return false
	}
	if c.nfirst >= 2 && c.first[1] != 0x03 {
		return false
	}
	return true
}

func newCappedConn(c net.Conn, max int64) *cappedConn {
	cc := &cappedConn{Conn: c, max: max}
	cc.remaining.Store(max)
	return cc
}

func (c *cappedConn) bytesRead() int64 { return c.max - c.remaining.Load() }

func (c *cappedConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.written.Add(int64(n))
	return n, err
}

func (c *cappedConn) Read(p []byte) (int, error) {
	rem := c.remaining.Load()
	if rem <= 0 {
		c.exceeded.Store(true)
		return 0, errReadCap
	}
	if int64(len(p)) > rem {
		p = p[:rem]
	}
	n, err := c.Conn.Read(p)
	c.remaining.Add(-int64(n))
	if n > 0 {
		c.mu.Lock()
		c.nfirst += copy(c.first[c.nfirst:], p[:n])
		c.mu.Unlock()
	}
	return n, err
}
