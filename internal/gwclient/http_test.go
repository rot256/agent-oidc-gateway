package gwclient

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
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
		if !errors.As(err, &apiErr) || apiErr.Status != http.StatusForbidden || apiErr.Code != "access_denied" {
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
		if !errors.As(err, &apiErr) || apiErr.Status != http.StatusNotFound || apiErr.Code != "not_found" {
			t.Fatalf("doTextGet err = %v, want 404 not_found", err)
		}
	})
}
