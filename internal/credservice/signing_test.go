package credservice

import (
	"errors"
	"strings"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
)

func TestSignCommitRejectsInvalidPayload(t *testing.T) {
	mgr := newConcManager(t, concConfig(t))
	s := concApprovedSession(t, mgr)
	for _, tt := range []struct {
		payload string
		want    error
	}{
		{"not a commit\n", sshpolicy.ErrInvalidCommit},
		{strings.Replace(concCommit, "author Example Owner", "author Another Person", 1), sshpolicy.ErrCommitIdentityMismatch},
	} {
		result, err := mgr.SignCommit(t.Context(), s.id, []byte(tt.payload))
		if result != nil || !errors.Is(err, tt.want) {
			t.Fatalf("SignCommit returned result=%t, err=%v, want %v", result != nil, err, tt.want)
		}
	}
}
