package gwclient

import (
	"errors"
	"strings"
	"testing"
)

func TestRunRejectsDuplicateReferenceNames(t *testing.T) {
	for _, ref := range []string{"V=gwref:token/fixture@https://api.example.com", "V=gwref:raw/fixture"} {
		for _, env := range [][]string{{"V=plain", ref}, {ref, "V=plain"}, {ref, ref}} {
			if _, _, err := parseRunReferences(env); !errors.Is(err, ErrRunUsage) || !strings.Contains(err.Error(), `duplicate environment variable "V"`) {
				t.Fatalf("duplicate reference: %v", err)
			}
		}
	}
}
