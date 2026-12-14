package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestRunRequiresHost(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run(nil, &out, &errb); code != 2 {
		t.Fatalf("code = %d", code)
	}
	if !strings.Contains(errb.String(), "usage") {
		t.Fatalf("stderr = %q", errb.String())
	}
}

func TestRunBadFlag(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"-nope"}, &out, &errb); code != 2 {
		t.Fatalf("code = %d", code)
	}
}

func TestRunNotImplemented(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"-host", "example.com"}, &out, &errb); code != 3 {
		t.Fatalf("code = %d", code)
	}
}

func TestRunTimeoutError(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"-host", "example.com", "-timeout", "-1s"}, &out, &errb); code != 1 {
		t.Fatalf("code = %d, stderr = %q", code, errb.String())
	}
}
