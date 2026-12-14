package gwclient

import (
	"net/http"
	"strings"
	"testing"
)

// A repository whose identity changed is fixed by releasing what binds it:
// a live grant with gw rm, the pending request with gw clear. gw names
// the one the gateway reported, never a grant that does not exist.
func TestRepositoryIdentityChangedAdvice(t *testing.T) {
	for _, tc := range []struct {
		code, want, not string
	}{
		{"repository_identity_changed", `remove the grant with "gw rm"`, `"gw clear"`},
		{"pending_repository_identity_changed", `clear the pending request with "gw clear" and run "gw add" again`, `"gw rm"`},
	} {
		got := FormatClientError(&RemoteAPIError{Status: http.StatusConflict, Code: tc.code})
		if !strings.Contains(got, tc.want) || strings.Contains(got, tc.not) {
			t.Errorf("%s shown as %q, want %q and not %q", tc.code, got, tc.want, tc.not)
		}
	}
}
