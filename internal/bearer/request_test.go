package bearer

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDerivedBearerPlacement(t *testing.T) {
	token := ForwardPrefix + strings.Repeat("a", 43)
	other := HetznerPrefix + strings.Repeat("b", 60)
	const header = "X-Api-Key"
	value := "key=" + token + "-suffix"
	for _, test := range []struct {
		name, path, reason string
		edit               func(http.Header)
	}{
		{"custom header", "/", "", nil},
		{"encoded path", "/gw%64_" + token[4:], "token_leakage", nil},
		{"different token in path", "/" + other, "token_leakage", nil},
		{"decoded query", "/?v=gwh%5F" + other[4:], "token_leakage", nil},
		{"query only", "/?v=" + token, "token_leakage", func(h http.Header) { h.Del(header) }},
		{"wrong family", "/", "missing_token", func(h http.Header) { h.Set(header, other) }},
		{"other family in header", "/", "multiple_tokens", func(h http.Header) { h.Set("X-Copy", other) }},
		{"duplicate header", "/", "multiple_tokens", func(h http.Header) { h.Add(header, value) }},
		{"header name", "/", "token_leakage", func(h http.Header) { h.Set(other, "x") }},
	} {
		t.Run(test.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, test.path, nil)
			r.Header.Set(header, value)
			if test.edit != nil {
				test.edit(r.Header)
			}
			got, reason := ExtractHeader(r, r.URL.Query(), ForwardPrefix)
			if reason != test.reason || (reason == "" && got != token) {
				t.Fatalf("ExtractHeader = %q, %q, want reason %q", got, reason, test.reason)
			}
		})
	}
	for _, v := range []string{token[:len(token)-1], token[:len(token)-1] + "+", token[:len(token)-1] + "="} {
		if Contains([]byte(v)) {
			t.Errorf("matched invalid format %q", v)
		}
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
