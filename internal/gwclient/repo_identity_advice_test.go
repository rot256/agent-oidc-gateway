package gwclient

import (
	"net/http"
	"strings"
	"testing"
)

// A repository whose identity changed is fixed by releasing what binds it:
// a live grant with bx rm, the pending request with bx clear. gw names
// the one Bastion reported, never a grant that does not exist.
func TestRepositoryIdentityChangedAdvice(t *testing.T) {
	for _, tc := range []struct {
		code, want, not string
	}{
		{"repository_identity_changed", `remove the grant with "bx rm"`, `"bx clear"`},
		{"pending_repository_identity_changed", `clear the pending request with "bx clear" and run "bx add" again`, `"bx rm"`},
	} {
		got := FormatClientError(&RemoteAPIError{Status: http.StatusConflict, Code: tc.code})
		if !strings.Contains(got, tc.want) || strings.Contains(got, tc.not) {
			t.Errorf("%s shown as %q, want %q and not %q", tc.code, got, tc.want, tc.not)
		}
	}
}
