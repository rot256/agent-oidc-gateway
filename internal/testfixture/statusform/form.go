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

// CSRF returns the CSRF token embedded in a status page form.
func CSRF(t testing.TB, html string) string {
	t.Helper()
	m := csrfField.FindStringSubmatch(html)
	if len(m) != 2 {
		t.Fatalf("csrf_token not found in HTML:\n%s", html)
	}
	return m[1]
}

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
