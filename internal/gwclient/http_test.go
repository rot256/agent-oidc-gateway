package gwclient

import (
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/errcode"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubapi"
)

type httpRoundTripFunc func(*http.Request) (*http.Response, error)

func (f httpRoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

type failingReadCloser struct {
	err error
}

func (f failingReadCloser) Read([]byte) (int, error) { return 0, f.err }
func (f failingReadCloser) Close() error             { return nil }

func TestBoundedGatewayResponses(t *testing.T) {
	readErr := errors.New("boom")

	newClient := func(status int, body io.ReadCloser) *http.Client {
		return &http.Client{
			Transport: httpRoundTripFunc(func(*http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: status,
					Header:     make(http.Header),
					Body:       body,
				}, nil
			}),
		}
	}

	t.Run("json exact limit", func(t *testing.T) {
		payload := `{"ok":true}`
		var dst struct {
			OK bool `json:"ok"`
		}
		err := doJSONRequest(t.Context(), newClient(http.StatusOK, io.NopCloser(strings.NewReader(payload))), http.MethodGet, "https://gw.example/test", "", nil, int64(len(payload)), &dst)
		if err != nil || !dst.OK {
			t.Fatalf("doJSONRequest = (%v, %+v), want (nil, OK=true)", err, dst)
		}
	})

	t.Run("json over limit", func(t *testing.T) {
		payload := `{"ok":true}`
		var dst map[string]any
		err := doJSONRequest(t.Context(), newClient(http.StatusOK, io.NopCloser(strings.NewReader(payload))), http.MethodGet, "https://gw.example/test", "", nil, int64(len(payload)-1), &dst)
		if !errors.Is(err, errResponseTooLarge) {
			t.Fatalf("doJSONRequest err = %v, want %v", err, errResponseTooLarge)
		}
	})

	t.Run("json read failure", func(t *testing.T) {
		var dst map[string]any
		err := doJSONRequest(t.Context(), newClient(http.StatusOK, failingReadCloser{err: readErr}), http.MethodGet, "https://gw.example/test", "", nil, 64, &dst)
		if !errors.Is(err, readErr) {
			t.Fatalf("doJSONRequest err = %v, want wrapped %v", err, readErr)
		}
	})

	t.Run("json non-200", func(t *testing.T) {
		body := `{"error":{"code":"access_denied"}}`
		var dst map[string]any
		err := doJSONRequest(t.Context(), newClient(http.StatusForbidden, io.NopCloser(strings.NewReader(body))), http.MethodGet, "https://gw.example/test", "", nil, 128, &dst)
		var apiErr *RemoteAPIError
		if !errors.As(err, &apiErr) || apiErr.Status != http.StatusForbidden || !apiErr.Code.IsZero() || apiErr.RawCode != "access_denied" {
			t.Fatalf("doJSONRequest err = %v, want 403 access_denied", err)
		}
	})

	t.Run("markdown exact limit", func(t *testing.T) {
		payload := "# Docs\n"
		got, err := doTextGet(t.Context(), newClient(http.StatusOK, io.NopCloser(strings.NewReader(payload))), "https://gw.example/docs", int64(len(payload)))
		if err != nil || got != payload {
			t.Fatalf("doTextGet = (%q, %v), want (%q, nil)", got, err, payload)
		}
	})

	t.Run("markdown over limit", func(t *testing.T) {
		payload := "# Docs\n"
		_, err := doTextGet(t.Context(), newClient(http.StatusOK, io.NopCloser(strings.NewReader(payload))), "https://gw.example/docs", int64(len(payload)-1))
		if !errors.Is(err, errResponseTooLarge) {
			t.Fatalf("doTextGet err = %v, want %v", err, errResponseTooLarge)
		}
	})

	t.Run("markdown read failure", func(t *testing.T) {
		_, err := doTextGet(t.Context(), newClient(http.StatusOK, failingReadCloser{err: readErr}), "https://gw.example/docs", 64)
		if !errors.Is(err, readErr) {
			t.Fatalf("doTextGet err = %v, want wrapped %v", err, readErr)
		}
	})

	t.Run("markdown non-200", func(t *testing.T) {
		body := `{"error":{"code":"not_found"}}`
		_, err := doTextGet(t.Context(), newClient(http.StatusNotFound, io.NopCloser(strings.NewReader(body))), "https://gw.example/docs", 128)
		var apiErr *RemoteAPIError
		if !errors.As(err, &apiErr) || apiErr.Status != http.StatusNotFound || apiErr.Code != errcode.NotFound {
			t.Fatalf("doTextGet err = %v, want 404 not_found", err)
		}
	})
}

func TestRemoteAPIErrorLockedMapping(t *testing.T) {
	newClient := func(status int, body string) *http.Client {
		return &http.Client{
			Transport: httpRoundTripFunc(func(*http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: status,
					Header:     make(http.Header),
					Body:       io.NopCloser(strings.NewReader(body)),
				}, nil
			}),
		}
	}

	var dst map[string]any
	err := doJSONRequest(t.Context(), newClient(http.StatusServiceUnavailable, `{"error":{"code":"locked","message":"Bxtion is locked."}}`), http.MethodGet, "https://gw.example/gw/v1/capabilities", "", nil, 1024, &dst)
	if !errors.Is(err, ErrGatewayLocked) {
		t.Fatalf("503 locked err = %v, want ErrGatewayLocked", err)
	}
	if err.Error() != ErrGatewayLocked.Error() {
		t.Fatalf("503 locked error text = %q, want %q", err.Error(), ErrGatewayLocked.Error())
	}
	if IsAuthenticationError(err) {
		t.Fatalf("503 locked must not be classified as an authentication error: %v", err)
	}
	var remote *RemoteAPIError
	if !errors.As(err, &remote) || remote.Status != http.StatusServiceUnavailable || remote.Code != errcode.Locked {
		t.Fatalf("503 locked err = %T %v, want RemoteAPIError 503 locked", err, err)
	}

	for _, tc := range []struct {
		name   string
		status int
		body   string
	}{
		{"503 unavailable", http.StatusServiceUnavailable, `{"error":{"code":"unavailable"}}`},
		{"503 shutting_down", http.StatusServiceUnavailable, `{"error":{"code":"shutting_down"}}`},
		{"503 store_fenced", http.StatusServiceUnavailable, `{"error":{"code":"store_fenced"}}`},
		{"503 empty body", http.StatusServiceUnavailable, ""},
		{"500 locked code", http.StatusInternalServerError, `{"error":{"code":"locked"}}`},
		{"403 locked code", http.StatusForbidden, `{"error":{"code":"locked"}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := doJSONRequest(t.Context(), newClient(tc.status, tc.body), http.MethodGet, "https://gw.example/gw/v1/capabilities", "", nil, 1024, &dst)
			if errors.Is(err, ErrGatewayLocked) {
				t.Fatalf("%s unexpectedly matched ErrGatewayLocked: %v", tc.name, err)
			}
		})
	}

	shutErr := doJSONRequest(t.Context(), newClient(http.StatusServiceUnavailable, `{"error":{"code":"shutting_down","message":"Bxtion is shutting down."}}`), http.MethodGet, "https://gw.example/gw/v1/capabilities", "", nil, 1024, &dst)
	if !errors.Is(shutErr, ErrGatewayShuttingDown) {
		t.Fatalf("503 shutting_down err = %v, want ErrGatewayShuttingDown", shutErr)
	}
	if errors.Is(shutErr, ErrGatewayLocked) || strings.Contains(shutErr.Error(), "locked") {
		t.Fatalf("503 shutting_down must not map to locked: %v", shutErr)
	}
	if !strings.Contains(shutErr.Error(), "shutting down") {
		t.Fatalf("503 shutting_down error text = %q, want shutting down description", shutErr.Error())
	}
	if IsAuthenticationError(shutErr) {
		t.Fatalf("503 shutting_down must not be classified as an authentication error: %v", shutErr)
	}
}

func TestDoJSONRequestDistinguishesUTF8FromSyntaxErrors(t *testing.T) {
	client := &http.Client{
		Transport: httpRoundTripFunc(func(*http.Request) (*http.Response, error) {
			t.Fatal("unexpected HTTP round-trip for locally invalid request body")
			return nil, nil
		}),
	}

	var dst map[string]any
	for _, tc := range []struct {
		name string
		in   any
	}{
		{name: "duplicate_members_raw_message", in: json.RawMessage(`{"a":1,"a":2}`)},
		{name: "duplicate_members_jsontext_value", in: jsontext.Value(`{"a":1,"a":2}`)},
		{name: "truncated_raw_message", in: json.RawMessage(`{`)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := doJSONRequest(t.Context(), client, http.MethodPost, "https://gw.example/test", "", tc.in, 1024, &dst)
			if !errors.Is(err, ErrInvalidJSON) {
				t.Fatalf("doJSONRequest(%s) = %v, want ErrInvalidJSON", tc.name, err)
			}
			if errors.Is(err, ErrInvalidUTF8) {
				t.Fatalf("doJSONRequest(%s) misclassified ASCII syntax error as ErrInvalidUTF8: %v", tc.name, err)
			}
			var synErr *jsontext.SyntacticError
			if !errors.As(err, &synErr) {
				t.Fatalf("doJSONRequest(%s) = %v, want wrapped *jsontext.SyntacticError", tc.name, err)
			}
			if got := FormatClientError(err); got != ErrInvalidJSON.Error() {
				t.Fatalf("FormatClientError(%s) = %q, want %q", tc.name, got, ErrInvalidJSON.Error())
			}
		})
	}

	for _, tc := range []struct {
		name string
		in   any
	}{
		{name: "invalid_utf8_ref", in: githubapi.PRCreateInput{Repo: "Acme/widgets", Head: "feat\xff"}},
		{name: "invalid_utf8_target", in: RequestSubmissionInput{Pairs: []PairInput{{Permission: "github:contents:write", Target: "Acme/widgets@feat\xff"}}}},
		{name: "invalid_utf8_raw_message", in: json.RawMessage("\"bad\xff\"")},
		{name: "invalid_utf8_jsontext_value", in: jsontext.Value("\"bad\xff\"")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := doJSONRequest(t.Context(), client, http.MethodPost, "https://gw.example/test", "", tc.in, 1024, &dst)
			if !errors.Is(err, ErrInvalidUTF8) {
				t.Fatalf("doJSONRequest(%s) = %v, want ErrInvalidUTF8", tc.name, err)
			}
			if errors.Is(err, ErrInvalidJSON) {
				t.Fatalf("doJSONRequest(%s) unexpectedly matched ErrInvalidJSON: %v", tc.name, err)
			}
		})
	}
}
