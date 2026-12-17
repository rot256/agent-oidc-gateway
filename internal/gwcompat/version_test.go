package gwcompat

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestMinimumCompatibility(t *testing.T) {
	for _, tc := range []struct {
		ua       string
		outdated bool
	}{
		{"gw/v0.1.0", true},
		{"gw/v0.2.3", true},
		{"gw/0.2.3", true},
		{"gw/v0.2.4", true},
		{"gw/0.2.4", true},
		{"gw/v0.3.0-rc.1", true},
		{"gw/v0.3.0", true},
		{"gw/0.3.0", true},
		{"gw/v0.3.2", true},
		{"gw/v0.4.0-rc.1", true},
		{"gw/v0.4.0", true},
		{"bx/v0.4.1", true},
		{"bx/v0.5.0", true},
		{"bx/0.5.1", true},
		{"bx/v0.6.0-rc.1", true},
		{"bx/v0.6.0", false},
		{"bx/0.6.0", false},
		{"bx/v0.6.1", false},
		{"gw/(devel)", false},
		{"gw/f13aef0", false},
		{"other/v0.1.0", false},
		{"", false},
	} {
		req := httptest.NewRequest(http.MethodPost, "/gw/v1/enroll", nil)
		if tc.ua != "" {
			req.Header.Set("User-Agent", tc.ua)
		}
		marked := Mark(req)
		got := Check(marked.Context()) != nil
		if got != tc.outdated {
			t.Errorf("Mark(%q): outdated = %v, want %v", tc.ua, got, tc.outdated)
		}
		// Calling Mark again is idempotent.
		if again := Check(Mark(marked).Context()) != nil; again != tc.outdated {
			t.Errorf("second Mark(%q): outdated = %v, want %v", tc.ua, again, tc.outdated)
		}
	}
}
