package cloudflare

import (
	"strings"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/logtext"
)

func TestSafeCloudflareLogFieldsEscapeAndBoundAsGiven(t *testing.T) {
	if got := safeCloudflareID("non-hex-id-123"); got != "non-hex-id-123" {
		t.Fatalf("safeCloudflareID(non-hex) = %q, want verbatim", got)
	}
	if got := safeCloudflareID("id\r\n\x00"); got != `id\x0d\x0a\x00` {
		t.Fatalf("safeCloudflareID(ctrl) = %q", got)
	}
	longIDA := strings.Repeat("a", 200) + "1"
	longIDB := strings.Repeat("a", 200) + "2"
	gotIDA := safeCloudflareID(longIDA)
	gotIDB := safeCloudflareID(longIDB)
	if len(gotIDA) > maxLoggedCloudflareFieldLen || !strings.HasSuffix(gotIDA, `\...#`+logtext.HashPrefix(longIDA)) {
		t.Fatalf("safeCloudflareID(longA) = %q (len=%d)", gotIDA, len(gotIDA))
	}
	if gotIDA == gotIDB {
		t.Fatalf("distinct long Cloudflare IDs logged identically: %q", gotIDA)
	}

	if got := safeCloudflareStatus("pending_rotation"); got != "pending_rotation" {
		t.Fatalf("safeCloudflareStatus(novel) = %q, want verbatim", got)
	}
	if got := safeCloudflareStatus("bad\nstatus"); got != `bad\x0astatus` {
		t.Fatalf("safeCloudflareStatus(ctrl) = %q", got)
	}
	longStatusA := strings.Repeat("s", 200) + "1"
	longStatusB := strings.Repeat("s", 200) + "2"
	gotStatusA := safeCloudflareStatus(longStatusA)
	gotStatusB := safeCloudflareStatus(longStatusB)
	if len(gotStatusA) > maxLoggedCloudflareFieldLen || !strings.HasSuffix(gotStatusA, `\...#`+logtext.HashPrefix(longStatusA)) {
		t.Fatalf("safeCloudflareStatus(longA) = %q (len=%d)", gotStatusA, len(gotStatusA))
	}
	if gotStatusA == gotStatusB {
		t.Fatalf("distinct long Cloudflare statuses logged identically: %q", gotStatusA)
	}
}
