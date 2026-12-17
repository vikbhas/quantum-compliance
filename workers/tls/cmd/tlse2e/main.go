//go:build qr_e2e

// Command tlse2e is the Playwright e2e backend. It exists only in qr_e2e builds and is
// never deployed. It generates a throwaway CA at startup (nothing is written to disk),
// starts two loopback TLS servers and runs the real worker (server.NewWorker, real
// netguard and checker) with only the fixture hostnames mapped to those servers:
//
//	pq.e2e-fixture.eu         TLS 1.3, X25519MLKEM768 only  -> grade A
//	classical.e2e-fixture.eu  TLS 1.3, X25519 only          -> grade B
//
// Every other hostname goes through the normal SSRF policy and public DNS.
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"syscall"
	"time"

	"quantumready/workers/tls/internal/netguard"
	"quantumready/workers/tls/internal/server"
	"quantumready/workers/tls/internal/trust"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	logger.Info(netguard.E2EMarker)
	if err := run(logger); err != nil {
		logger.Error("tlse2e stopped", "err", err)
		os.Exit(1)
	}
}

func run(logger *slog.Logger) error {
	caCert, caKey, err := newCA()
	if err != nil {
		return err
	}
	roots, err := trust.FromCerts(caCert)
	if err != nil {
		return err
	}
	fixtures := map[string][]tls.CurveID{
		"pq.e2e-fixture.eu":        {tls.X25519MLKEM768},
		"classical.e2e-fixture.eu": {tls.X25519},
	}
	for host, groups := range fixtures {
		cert, err := issue(caCert, caKey, host)
		if err != nil {
			return err
		}
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return err
		}
		defer ln.Close()
		cfg := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13, CurvePreferences: groups}
		go serveTLS(tls.NewListener(ln, cfg))
		if err := netguard.E2EMapHost(host, netip.MustParseAddrPort(ln.Addr().String())); err != nil {
			return err
		}
	}
	addr := os.Getenv("TLS_WORKER_ADDR")
	if addr == "" {
		addr = "127.0.0.1:18081"
	}
	srv, err := server.NewWorker(server.WorkerConfig{
		Addr: addr, Token: os.Getenv("TLS_WORKER_TOKEN"), DNSServer: "9.9.9.9:53", Roots: roots, Logger: logger,
	})
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	errc := make(chan error, 1)
	go func() { errc <- srv.ListenAndServe() }()
	logger.Info("listening", "addr", addr)
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := srv.Shutdown(sctx); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func serveTLS(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(10 * time.Second))
			_ = c.(*tls.Conn).Handshake()
			_, _ = c.Read(make([]byte, 1))
		}()
	}
}

func newCA() (*x509.Certificate, *ecdsa.PrivateKey, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "QuantumReady e2e CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	cert, err := x509.ParseCertificate(der)
	return cert, key, err
}

func issue(ca *x509.Certificate, caKey *ecdsa.PrivateKey, host string) (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: host}, DNSNames: []string{host},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(90 * 24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}
