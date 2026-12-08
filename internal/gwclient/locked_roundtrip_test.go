package gwclient

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

type failingTransport struct{ err error }

func (f failingTransport) RoundTrip(*http.Request) (*http.Response, error) { return nil, f.err }

func TestLockedRoundTripperRelabelsOnlySafeFailures(t *testing.T) {
	cases := []struct {
		method     string
		err        error
		wantLocked bool
	}{
		{http.MethodGet, io.ErrUnexpectedEOF, true},
		{http.MethodPost, io.ErrUnexpectedEOF, false},
		{http.MethodDelete, io.EOF, false},
		{http.MethodGet, errors.New("dial tcp: connection refused"), false},
		{http.MethodPost, tls.AlertError(116), true}, // handshake refused: request never processed
	}
	for _, tc := range cases {
		probes := 0
		rt := &lockedStateRoundTripper{
			base: failingTransport{tc.err},
			probe: func(context.Context) (GatewayState, error) {
				probes++
				return GatewayStateLocked, nil
			},
		}
		req, err := http.NewRequest(tc.method, "https://gw.example/gw/v1/raw/redeem", strings.NewReader("{}"))
		if err != nil {
			t.Fatal(err)
		}
		_, gotErr := rt.RoundTrip(req)
		var apiErr *RemoteAPIError
		locked := errors.As(gotErr, &apiErr) && apiErr.confirmedLocked
		if locked != tc.wantLocked {
			t.Errorf("%s with %v: locked=%v, want %v (err %v)", tc.method, tc.err, locked, tc.wantLocked, gotErr)
		}
		if !tc.wantLocked && probes != 0 {
			t.Errorf("%s with %v probed the gateway state %d times", tc.method, tc.err, probes)
		}
		if !tc.wantLocked && !errors.Is(gotErr, tc.err) {
			t.Errorf("%s with %v: original error lost, got %v", tc.method, tc.err, gotErr)
		}
	}
}
