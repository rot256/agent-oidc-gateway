package gwclient

import (
	"net/http"
	"testing"
)

// A gateway refusal message is escaped for the terminal once, not again by
// every formatter it passes through.
func TestPolicyMessageEscapedOnce(t *testing.T) {
	err := parseRemoteAPIError(&http.Response{StatusCode: http.StatusForbidden, Header: make(http.Header)}, []byte(`{"error":{"code":"permission_denied","message":"use a\\b"}}`))
	want := `gateway error (403 permission_denied): request denied by gateway policy: use a\\b`
	for name, got := range map[string]string{"FormatClientError": FormatClientError(err), "FormatGitHubAPIError": FormatGitHubAPIError(err)} {
		if got != want {
			t.Fatalf("%s = %q, want %q", name, got, want)
		}
	}
}
