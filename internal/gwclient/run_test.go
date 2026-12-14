package gwclient

import (
	"errors"
	"strings"
	"testing"
)

func TestRunRejectsDuplicateReferenceNames(t *testing.T) {
	for _, ref := range []string{"V=bxref:token/fixture@https://api.example.com", "V=bxref:raw/fixture"} {
		for _, env := range [][]string{{"V=plain", ref}, {ref, "V=plain"}, {ref, ref}} {
			if _, _, _, err := parseRunReferences(env); !errors.Is(err, ErrRunUsage) || !strings.Contains(err.Error(), `duplicate environment variable "V"`) {
				t.Fatalf("duplicate reference: %v", err)
			}
		}
	}
}
