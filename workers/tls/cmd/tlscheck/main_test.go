package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"quantumready/workers/tls/internal/checker"
	"quantumready/workers/tls/internal/trust"
)

func fakeCheck(res checker.Result, gotHost *string, gotDNS *string) checkFunc {
	return func(_ context.Context, host, dns string, roots *trust.Anchors) checker.Result {
		if !roots.Usable() {
			panic("check called without trust anchors")
		}
		*gotHost, *gotDNS = host, dns
		return res
	}
}

func TestRunRequiresHost(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run(nil, &out, &errb, nil); code != 2 {
		t.Fatalf("code = %d", code)
	}
	if !strings.Contains(errb.String(), "usage") {
		t.Fatalf("stderr = %q", errb.String())
	}
}

func TestRunBadFlag(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"-nope"}, &out, &errb, nil); code != 2 {
		t.Fatalf("code = %d", code)
	}
}

func TestRunPrintsObservationJSON(t *testing.T) {
	var out, errb bytes.Buffer
	var host, dns string
	res := checker.Result{Observation: &checker.Observation{TLSVersion: "1.3", KexGroup: "X25519MLKEM768", X25519MLKEM768: true}}
	if code := run([]string{"-host", "example.com", "-dns", "1.1.1.1:53"}, &out, &errb, fakeCheck(res, &host, &dns)); code != 0 {
		t.Fatalf("code = %d, stderr = %q", code, errb.String())
	}
	if host != "example.com" || dns != "1.1.1.1:53" {
		t.Fatalf("host=%q dns=%q", host, dns)
	}
	var got checker.Result
	if err := json.Unmarshal(out.Bytes(), &got); err != nil || got.Observation == nil || got.Observation.KexGroup != "X25519MLKEM768" {
		t.Fatalf("%v %s", err, out.String())
	}
}

func TestRunErrorCodeExitsOne(t *testing.T) {
	var out, errb bytes.Buffer
	var host, dns string
	if code := run([]string{"-host", "example.com"}, &out, &errb, fakeCheck(checker.Result{Error: checker.ErrNoPublicAddress}, &host, &dns)); code != 1 {
		t.Fatalf("code = %d", code)
	}
	if dns != defaultDNS {
		t.Fatalf("dns default = %q", dns)
	}
	if !strings.Contains(out.String(), "no_public_address") {
		t.Fatalf("stdout = %q", out.String())
	}
}

func TestRunTimeoutFlagApplied(t *testing.T) {
	var out, errb bytes.Buffer
	var deadline time.Time
	check := func(ctx context.Context, _, _ string, _ *trust.Anchors) checker.Result {
		deadline, _ = ctx.Deadline()
		return checker.Result{Error: checker.ErrTimeout}
	}
	if code := run([]string{"-host", "example.com", "-timeout", "2s"}, &out, &errb, check); code != 1 {
		t.Fatalf("code = %d", code)
	}
	if time.Until(deadline) > 2*time.Second || deadline.IsZero() {
		t.Fatalf("deadline %v", deadline)
	}
}

// The real check path goes through netguard: an invalid DNS server is an internal error,
// and an IP literal is refused before any network access.
func TestDefaultCheck(t *testing.T) {
	roots, err := trust.Bundled()
	if err != nil {
		t.Fatal(err)
	}
	if res := defaultCheck(context.Background(), "example.com", "not-an-ip", roots); res.Error != checker.ErrInternal {
		t.Fatalf("%+v", res)
	}
	if res := defaultCheck(context.Background(), "127.0.0.1", "9.9.9.9:53", roots); res.Error != checker.ErrInternal {
		t.Fatalf("%+v", res)
	}
}

// DA-tls-checker-1/2: the CLI refuses to run with a missing, empty or unparsable bundle and
// never falls back to system roots.
func TestRunTrustAnchors(t *testing.T) {
	dir := t.TempDir()
	empty := filepath.Join(dir, "empty.pem")
	_ = os.WriteFile(empty, nil, 0o600)
	called := false
	check := func(context.Context, string, string, *trust.Anchors) checker.Result {
		called = true
		return checker.Result{}
	}
	for _, path := range []string{filepath.Join(dir, "missing.pem"), empty, "relative.pem"} {
		var out, errb bytes.Buffer
		if code := run([]string{"-host", "example.com", "-ca-bundle", path}, &out, &errb, check); code != 2 {
			t.Fatalf("%s: code %d", path, code)
		}
		if !strings.Contains(errb.String(), "trust anchors") {
			t.Fatalf("stderr = %q", errb.String())
		}
	}
	if called {
		t.Fatal("check ran without valid trust anchors")
	}
	var gotRoots *trust.Anchors
	check2 := func(_ context.Context, _, _ string, r *trust.Anchors) checker.Result {
		gotRoots = r
		return checker.Result{Error: checker.ErrTimeout}
	}
	var out, errb bytes.Buffer
	_ = run([]string{"-host", "example.com"}, &out, &errb, check2)
	if gotRoots.Len() != trust.BundledCount {
		t.Fatalf("default roots = %d", gotRoots.Len())
	}
}
