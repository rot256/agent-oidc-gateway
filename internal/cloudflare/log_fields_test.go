package cloudflare

import (
	"strings"
	"testing"
)

func TestSafeCloudflareLogFieldsEscapeAndBoundAsGiven(t *testing.T) {
	if got := safeCloudflareID("non-hex-id-123"); got != "non-hex-id-123" {
		t.Fatalf("safeCloudflareID(non-hex) = %q, want verbatim", got)
	}
	if got := safeCloudflareID("id\r\n\x00"); got != `id\x0d\x0a\x00` {
		t.Fatalf("safeCloudflareID(ctrl) = %q", got)
	}
	if got := safeCloudflareID(strings.Repeat("a", 200)); len(got) > maxLoggedCloudflareFieldLen || !strings.HasSuffix(got, `\...`) {
		t.Fatalf("safeCloudflareID(long) = %q (len=%d)", got, len(got))
	}

	if got := safeCloudflareStatus("pending_rotation"); got != "pending_rotation" {
		t.Fatalf("safeCloudflareStatus(novel) = %q, want verbatim", got)
	}
	if got := safeCloudflareStatus("bad\nstatus"); got != `bad\x0astatus` {
		t.Fatalf("safeCloudflareStatus(ctrl) = %q", got)
	}
	if got := safeCloudflareStatus(strings.Repeat("s", 200)); len(got) > maxLoggedCloudflareFieldLen || !strings.HasSuffix(got, `\...`) {
		t.Fatalf("safeCloudflareStatus(long) = %q (len=%d)", got, len(got))
	}
}
