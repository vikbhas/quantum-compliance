// Command tlscheck observes one domain's public TLS handshake from the command line and
// prints the observation (or error code) as JSON. Grading happens in packages/shared.
// It uses the same SSRF guard (netguard) and the same explicit trust anchors (the pinned,
// embedded Mozilla bundle, or -ca-bundle) as the worker; it never uses system roots.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"

	"quantumready/workers/tls/internal/checker"
	"quantumready/workers/tls/internal/netguard"
	"quantumready/workers/tls/internal/trust"
)

const defaultDNS = "9.9.9.9:53"

type checkFunc func(ctx context.Context, host, dns string, roots *trust.Anchors) checker.Result

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, defaultCheck))
}

func defaultCheck(ctx context.Context, host, dns string, roots *trust.Anchors) checker.Result {
	r, err := netguard.NewDNSResolver(dns)
	if err != nil {
		return checker.Result{Error: checker.ErrInternal}
	}
	return checker.Check(ctx, host, checker.Options{Network: netguard.New(netguard.Config{Resolver: r}), Roots: roots})
}

func run(args []string, stdout, stderr io.Writer, check checkFunc) int {
	fs := flag.NewFlagSet("tlscheck", flag.ContinueOnError)
	fs.SetOutput(stderr)
	host := fs.String("host", "", "domain to check, e.g. example.com (port 443 only)")
	dns := fs.String("dns", defaultDNS, "public recursive DNS resolver, ip:port")
	timeout := fs.Duration("timeout", checker.DefaultBudget, "overall timeout")
	caBundle := fs.String("ca-bundle", "", "absolute path to a PEM root bundle (default: embedded pinned Mozilla bundle)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *host == "" {
		fmt.Fprintln(stderr, "usage: tlscheck -host example.com [-dns 9.9.9.9:53] [-timeout 10s] [-ca-bundle /abs/roots.pem]")
		return 2
	}
	roots, err := trust.Load(*caBundle)
	if err != nil {
		fmt.Fprintf(stderr, "tlscheck: cannot load trust anchors: %v\n", err)
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	res := check(ctx, *host, *dns, roots)
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(res)
	if res.Error != "" {
		return 1
	}
	return 0
}
