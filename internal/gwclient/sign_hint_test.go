package gwclient

import (
	"strings"
	"testing"
)

// Signing without sign:commit names gw add only when policy allows the
// grant; when it refuses it, the message says to ask the human.
func TestMissingSignCommitFollowsPolicy(t *testing.T) {
	refused := (&MissingSignCommitGrantError{Operation: "commit signing", Refused: true}).Error()
	if strings.Contains(refused, "gw add") || !strings.Contains(refused, "gateway policy does not allow it: ask the human") ||
		!strings.Contains(refused, "git commit --no-gpg-sign") {
		t.Fatalf("refused sign:commit message = %q, want ask the human and no gw add", refused)
	}
	allowed := (&MissingSignCommitGrantError{Operation: "commit signing"}).Error()
	if !strings.Contains(allowed, `run "gw add sign:commit"`) {
		t.Fatalf("allowed sign:commit message = %q, want the gw add command", allowed)
	}
}

// Signing without sign:tag names gw add only when policy allows the
// grant; when it refuses it, the message says to ask the human.
func TestMissingSignTagFollowsPolicy(t *testing.T) {
	refused := (&MissingSignTagGrantError{Operation: "tag signing", Refused: true}).Error()
	if strings.Contains(refused, "gw add") || !strings.Contains(refused, "gateway policy does not allow it: ask the human") ||
		!strings.Contains(refused, "git tag --no-sign") || !strings.Contains(refused, "tag.gpgSign=false") {
		t.Fatalf("refused sign:tag message = %q, want ask the human and no gw add", refused)
	}
	allowed := (&MissingSignTagGrantError{Operation: "tag signing"}).Error()
	if !strings.Contains(allowed, `run "gw add sign:tag"`) || !strings.Contains(allowed, "git tag --no-sign") {
		t.Fatalf("allowed sign:tag message = %q, want the gw add command", allowed)
	}
}
