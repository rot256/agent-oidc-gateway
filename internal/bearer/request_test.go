package bearer

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDerivedBearerPlacement(t *testing.T) {
	for _, format := range []struct {
		prefix string
		length int
		other  string
		header string
		before string
		after  string
	}{
		{ForwardPrefix, ForwardLength, HetznerPrefix + strings.Repeat("a", 60), "X-Api-Key", "key=", "-suffix"},
		{HetznerPrefix, HetznerLength, ForwardPrefix + strings.Repeat("a", 43), "Authorization", "Bearer ", ""},
	} {
		token := format.prefix + strings.Repeat("A", format.length-len(format.prefix)-2) + "-_"
		value := format.before + token + format.after
		t.Run(format.prefix, func(t *testing.T) {
			for _, test := range []struct {
				name string
				path string
				edit func(*http.Request)
				want string
			}{
				{"exact", "/", nil, ""},
				{"encoded path", "/" + format.prefix[:3] + "%5F" + token[4:], nil, "token_leakage"},
				{"decoded query", "/?v=" + format.prefix[:3] + "%5F" + token[4:], nil, "token_leakage"},
				{"header copy", "/", func(r *http.Request) { r.Header.Set("X-Copy", token) }, "token_leakage"},
				{"duplicate header", "/", func(r *http.Request) { r.Header.Add(format.header, value) }, "token_misplaced"},
				{"too long", "/", func(r *http.Request) { r.Header.Set(format.header, value+"a") }, "token_misplaced"},
				{"wrong header", "/", func(r *http.Request) { r.Header.Del(format.header); r.Header.Set("X-Copy", token) }, "token_misplaced"},
			} {
				t.Run(test.name, func(t *testing.T) {
					r := httptest.NewRequest(http.MethodGet, test.path, nil)
					r.Header.Set(format.header, value)
					if test.edit != nil {
						test.edit(r)
					}
					query := r.URL.Query()
					got, count := Extract(format.prefix, format.length, r.Header, query, r.URL.RawQuery)
					if got != token || count != 1 {
						t.Fatalf("Extract = %q, %d", got, count)
					}
					if got := CheckPlacement(r, query, token, format.header, value); got != test.want {
						t.Errorf("CheckPlacement = %q, want %q", got, test.want)
					}
				})
			}
			for _, wrong := range []string{format.other, token[:len(token)-1], token[:len(token)-1] + "+", token[:len(token)-1] + "="} {
				headers := http.Header{"Authorization": {"Bearer " + wrong}}
				if _, count := Extract(format.prefix, format.length, headers, nil, ""); count != 0 {
					t.Errorf("credential %q matched %s", wrong, format.prefix)
				}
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
