package tokenproxy

import (
	"strings"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/logtext"
)

func TestSafeLogMethodEscapesAndBoundsAsGiven(t *testing.T) {
	if got := safeLogMethod("PROPFIND"); got != "PROPFIND" {
		t.Fatalf("safeLogMethod(PROPFIND) = %q, want PROPFIND", got)
	}
	if got := safeLogMethod("CUSTOM\r\nMETHOD"); got != `CUSTOM\x0d\x0aMETHOD` {
		t.Fatalf("safeLogMethod(ctrl) = %q", got)
	}
	longA := strings.Repeat("M", 200) + "A"
	longB := strings.Repeat("M", 200) + "B"
	gotA := safeLogMethod(longA)
	gotB := safeLogMethod(longB)
	if len(gotA) > maxLoggedMethodLen || !strings.HasSuffix(gotA, `\...#`+logtext.HashPrefix(longA)) {
		t.Fatalf("safeLogMethod(longA) = %q (len=%d)", gotA, len(gotA))
	}
	if len(gotB) > maxLoggedMethodLen || !strings.HasSuffix(gotB, `\...#`+logtext.HashPrefix(longB)) {
		t.Fatalf("safeLogMethod(longB) = %q (len=%d)", gotB, len(gotB))
	}
	if gotA == gotB {
		t.Fatalf("distinct long HTTP methods logged identically: %q", gotA)
	}
}
