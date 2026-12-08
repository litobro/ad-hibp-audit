package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/litobro/ad-hibp-audit/internal/version"
)

func TestRunUnknownCommand(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"bogus"}, &stdout, &stderr)
	if code != 2 {
		t.Fatalf("exit code = %d, want 2", code)
	}
	if !strings.Contains(stderr.String(), "usage: adhibp") {
		t.Fatalf("stderr = %q, want it to contain %q", stderr.String(), "usage: adhibp")
	}
}

func TestVersionCommand(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"version"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr=%q)", code, stderr.String())
	}
	if got, want := strings.TrimSpace(stdout.String()), version.String(); got != want {
		t.Fatalf("stdout = %q, want %q", got, want)
	}
}
