package bearer

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
)

func TestExtractForwardHeader(t *testing.T) {
	token := ForwardPrefix + strings.Repeat("a", 43)
	token2 := ForwardPrefix + strings.Repeat("c", 43)
	literalToken := ForwardPrefix + strings.Repeat("l", 43)
	other := HetznerPrefix + strings.Repeat("b", 60)
	const header = "X-Api-Key"
	apiKeyTmpl := HeaderTemplate{Header: header, Prefix: "key=", Suffix: "-suffix"}
	authBearerTmpl := HeaderTemplate{Header: "Authorization", Prefix: "Bearer "}
	configured := []HeaderTemplate{apiKeyTmpl, authBearerTmpl}
	value := "key=" + token + "-suffix"
	for _, test := range []struct {
		name, path string
		templates  []HeaderTemplate
		wantErr    error
		edit       func(http.Header)
	}{
		{"custom header", "/", configured, nil, nil},
		{"deduplicates configured templates", "/", []HeaderTemplate{
			{Header: "x-api-key", Prefix: "key=", Suffix: "-suffix"},
			apiKeyTmpl,
			authBearerTmpl,
		}, nil, nil},
		{"ignores path and query", "/" + token + "?v=" + other, configured, nil, nil},
		{"ignores header name", "/", configured, nil, func(h http.Header) { h.Set(other, "x") }},
		{"ignores other family in header", "/", configured, nil, func(h http.Header) { h.Set("X-Copy", other) }},
		{"ignores unrelated token-shaped header", "/", configured, nil, func(h http.Header) { h.Set("X-Request-Id", token2) }},
		{"ignores non-matching value in other configured header", "/", configured, nil, func(h http.Header) { h.Set("Authorization", "Basic "+token2) }},
		{"token only in unconfigured header is missing", "/", configured, ErrMissingToken, func(h http.Header) {
			h.Del(header)
			h.Set("X-Request-Id", token)
		}},
		{"token-shaped substring not matching template is missing", "/", configured, ErrMissingToken, func(h http.Header) {
			h.Set(header, "other="+token+"-suffix")
		}},
		{"no configured templates is missing", "/", nil, ErrMissingToken, nil},
		{"query only is missing", "/?v=" + token, configured, ErrMissingToken, func(h http.Header) { h.Del(header) }},
		{"wrong family", "/", configured, ErrMissingToken, func(h http.Header) { h.Set(header, "key="+other+"-suffix") }},
		{"duplicate matching value in one field", "/", configured, ErrMultipleTokens, func(h http.Header) { h.Add(header, value) }},
		{"repeated field with one non-matching value", "/", configured, nil, func(h http.Header) { h.Add(header, "other="+token2) }},
		{"two configured injection headers", "/", configured, ErrMultipleTokens, func(h http.Header) { h.Set("Authorization", "Bearer "+token2) }},
		{"short token", "/", configured, ErrMissingToken, func(h http.Header) { h.Set(header, "key="+token[:len(token)-1]+"-suffix") }},
		{"non-base64url plus", "/", configured, ErrMissingToken, func(h http.Header) { h.Set(header, "key="+token[:len(token)-1]+"+-suffix") }},
		{"non-base64url equals", "/", configured, ErrMissingToken, func(h http.Header) { h.Set(header, "key="+token[:len(token)-1]+"=-suffix") }},
		{"token-shaped literal prefix in template", "/", []HeaderTemplate{
			{Header: header, Prefix: literalToken + ":"},
		}, nil, func(h http.Header) { h.Set(header, literalToken+":"+token) }},
		{"token-shaped literal suffix in template", "/", []HeaderTemplate{
			{Header: header, Suffix: ":" + literalToken},
		}, nil, func(h http.Header) { h.Set(header, token+":"+literalToken) }},
	} {
		t.Run(test.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, test.path, nil)
			r.Header.Set(header, value)
			if test.edit != nil {
				test.edit(r.Header)
			}
			got, err := ExtractForwardHeader(r, test.templates)
			if !errors.Is(err, test.wantErr) || (err == nil && got != token) {
				t.Fatalf("ExtractForwardHeader = (%q, %v), want (%q, %v)", got, err, token, test.wantErr)
			}
		})
	}
}

func TestExtractAuthorizationBearer(t *testing.T) {
	token := HetznerPrefix + strings.Repeat("b", 60)
	for _, test := range []struct {
		name   string
		path   string
		edit   func(http.Header)
		want   string
		reason auditlog.DenialCode
	}{
		{"valid bearer", "/", func(h http.Header) { h.Set("Authorization", "Bearer "+token) }, token, auditlog.DenialCode{}},
		{"ignores query and other headers", "/?v=" + token, func(h http.Header) {
			h.Set("Authorization", "Bearer "+token)
			h.Set("X-Extra", token)
		}, token, auditlog.DenialCode{}},
		{"missing header", "/?v=" + token, nil, "", auditlog.DenialMissingToken},
		{"wrong scheme", "/", func(h http.Header) { h.Set("Authorization", "Basic "+token) }, "", auditlog.DenialMissingToken},
		{"empty bearer", "/", func(h http.Header) { h.Set("Authorization", "Bearer ") }, "", auditlog.DenialMissingToken},
		{"duplicate header", "/", func(h http.Header) {
			h.Add("Authorization", "Bearer "+token)
			h.Add("Authorization", "Bearer "+token)
		}, "", auditlog.DenialTokenMisplaced},
	} {
		t.Run(test.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, test.path, nil)
			if test.edit != nil {
				test.edit(r.Header)
			}
			got, reason := ExtractAuthorizationBearer(r)
			if got != test.want || reason != test.reason {
				t.Fatalf("ExtractAuthorizationBearer = (%q, %q), want (%q, %q)", got, reason, test.want, test.reason)
			}
		})
	}
}

func TestBearerPeerUsesTLSRemoteAddress(t *testing.T) {
	for _, test := range []struct {
		scheme string
		remote string
		want   string
	}{
		{"https", "192.0.2.1:42", "192.0.2.1"},
		{"https", "[::ffff:192.0.2.1]:42", "192.0.2.1"},
		{"https", "[2001:db8::1]:42", "2001:db8::1"},
		{"https", "invalid:42", "invalid IP"},
		{"http", "192.0.2.1:42", "invalid IP"},
	} {
		r := httptest.NewRequest(http.MethodGet, test.scheme+"://gateway.example/", nil)
		r.RemoteAddr = test.remote
		r.Header.Set("X-Forwarded-For", "203.0.113.1")
		r.Header.Set("Forwarded", "for=203.0.113.1")
		if got := PeerIP(RequestContext(r)).String(); got != test.want {
			t.Errorf("%s %s peer = %s, want %s", test.scheme, test.remote, got, test.want)
		}
	}
}
