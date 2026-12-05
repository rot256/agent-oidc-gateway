// Package statusform reads status page forms in HTTP tests.
package statusform

import (
	"net/url"
	"regexp"
	"testing"
)

var (
	csrfField  = regexp.MustCompile(`name="csrf_token" value="([^"]+)"`)
	termsField = regexp.MustCompile(`name="approval_terms" value="([a-f0-9]+)"`)
)

// Approval returns the inputs needed to submit the continue form.
func Approval(t testing.TB, html string) url.Values {
	t.Helper()
	csrf := csrfField.FindStringSubmatch(html)
	terms := termsField.FindStringSubmatch(html)
	if csrf == nil || terms == nil {
		t.Fatal("approval form is missing a CSRF token or approval terms")
	}
	return url.Values{"csrf_token": {csrf[1]}, "approval_terms": {terms[1]}}
}
