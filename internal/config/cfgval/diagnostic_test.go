package cfgval

import (
	"errors"
	"strings"
	"testing"
)

func TestCheckErrorReturnsSafeMessageAndUnwrapsCause(t *testing.T) {
	sentinel := errors.New("underlying cause with secret=ghp_12345")
	err := Check("invalid configuration field", sentinel)
	if err.Error() != "invalid configuration field" {
		t.Fatalf("Error() = %q, want safe message", err.Error())
	}
	if strings.Contains(err.Error(), "ghp_12345") {
		t.Fatalf("Error() leaked cause: %q", err.Error())
	}
	if !errors.Is(err, sentinel) {
		t.Fatal("errors.Is failed to match unwrapped cause")
	}
	diag := Diagnostic(err, "fallback")
	if diag.Error() != "invalid configuration field" {
		t.Fatalf("Diagnostic() = %q, want safe message", diag.Error())
	}
}
