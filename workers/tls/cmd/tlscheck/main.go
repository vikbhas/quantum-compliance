// Command tlscheck grades one domain's public TLS configuration from the command line.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"quantumready/workers/tls/internal/checker"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("tlscheck", flag.ContinueOnError)
	fs.SetOutput(stderr)
	host := fs.String("host", "", "domain to check, e.g. example.com")
	timeout := fs.Duration("timeout", 10*time.Second, "overall timeout")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *host == "" {
		fmt.Fprintln(stderr, "usage: tlscheck -host example.com")
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	res, err := checker.Check(ctx, *host)
	if errors.Is(err, checker.ErrNotImplemented) {
		fmt.Fprintln(stderr, "tlscheck: not implemented yet")
		return 3
	}
	if err != nil {
		fmt.Fprintf(stderr, "tlscheck: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "%s:%d\n", res.Host, res.Port)
	return 0
}
