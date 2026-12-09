package hcloudproxy

import (
	"strings"
	"testing"
)

func TestSafeLogMethodEscapesAndBoundsAsGiven(t *testing.T) {
	if got := safeLogMethod("PROPFIND"); got != "PROPFIND" {
		t.Fatalf("safeLogMethod(PROPFIND) = %q, want PROPFIND", got)
	}
	if got := safeLogMethod("BAD\nMETHOD"); got != `BAD\x0aMETHOD` {
		t.Fatalf("safeLogMethod(ctrl) = %q", got)
	}
	if got := safeLogMethod(strings.Repeat("M", 200)); len(got) > maxLoggedMethodLen || !strings.HasSuffix(got, `\...`) {
		t.Fatalf("safeLogMethod(long) = %q (len=%d)", got, len(got))
	}
}
