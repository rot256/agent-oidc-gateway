package logscrub

import (
	"fmt"
	"strings"
	"testing"
)

func TestScrubWrappedGatewayCredentials(t *testing.T) {
	for _, f := range []struct {
		prefix string
		n      int
	}{
		{"gwc_", 43},
		{"gwd_", 43},
		{"gwh_", 60},
	} {
		token := f.prefix + strings.Repeat("a", f.n-2) + "-_"
		for i := 1; i < len(token); i++ {
			t.Run(fmt.Sprintf("%s%d", f.prefix, i), func(t *testing.T) {
				raw := "before Bearer " + token[:i] + "\r\n  " + token[i:] + "\nafter next-event"
				want := "before Bearer " + f.prefix + "[REDACTED]\nafter next-event"
				if got := Scrub(raw); got != want {
					t.Fatalf("got %q, want %q", got, want)
				}
			})
		}
		raw := "a path /" + strings.Replace(token, "_", "%5F", 1) + "?foo=bar"
		want := "a path /" + f.prefix + "[REDACTED]?foo=bar"
		if got := Scrub(raw); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
	if got := Scrub("before gwh_12345678; after"); got != "before gwh_[REDACTED]; after" {
		t.Errorf("contiguous fragment redaction = %q", got)
	}
	raw := "ordinary text gwd_\nunfinished\nmore log lines"
	if got := Scrub(raw); got != raw {
		t.Errorf("ordinary text changed: %q", got)
	}
}
