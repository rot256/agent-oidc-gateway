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
	nonceField = regexp.MustCompile(`name="request_nonce" value="([a-f0-9]+)"`)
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

// RequestNonce returns the request_nonce embedded in an approval or decline form.
func RequestNonce(t testing.TB, html string) string {
	t.Helper()
	m := nonceField.FindStringSubmatch(html)
	if len(m) != 2 {
		t.Fatalf("request_nonce not found in HTML:\n%s", html)
	}
	return m[1]
}

// Approval returns the inputs needed to submit the continue form.
func Approval(t testing.TB, html string) url.Values {
	t.Helper()
	csrf := csrfField.FindStringSubmatch(html)
	terms := termsField.FindStringSubmatch(html)
	nonce := nonceField.FindStringSubmatch(html)
	if csrf == nil || terms == nil || nonce == nil {
		t.Fatal("approval form is missing a CSRF token, approval terms, or request nonce")
	}
	return url.Values{"csrf_token": {csrf[1]}, "approval_terms": {terms[1]}, "request_nonce": {nonce[1]}}
}

// Decline returns the inputs needed to submit the decline form.
func Decline(t testing.TB, html string) url.Values {
	t.Helper()
	csrf := csrfField.FindStringSubmatch(html)
	nonce := nonceField.FindStringSubmatch(html)
	if csrf == nil || nonce == nil {
		t.Fatal("decline form is missing a CSRF token or request nonce")
	}
	return url.Values{"csrf_token": {csrf[1]}, "request_nonce": {nonce[1]}}
}
