package tlsutil

import (
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestPeerAlert(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	srv.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert, MinVersion: tls.VersionTLS13}
	srv.StartTLS()
	defer srv.Close()
	_, err := srv.Client().Get(srv.URL)
	alert, ok := PeerAlert(err)
	if !ok || alert != 116 || !IsClientCertificateAlert(alert) || alert.Error() != "tls: certificate required" {
		t.Fatalf("PeerAlert(%v) = %d, %v", err, alert, ok)
	}
	for _, err := range []error{
		nil,
		errors.New("tls: certificate required"),
		&net.OpError{Op: "remote error", Err: errors.New("tls: certificate required")},
		&net.OpError{Op: "dial", Err: errors.New("connection refused")},
	} {
		if a, ok := PeerAlert(err); ok {
			t.Errorf("PeerAlert(%v) = %d, want none", err, a)
		}
	}
	if IsClientCertificateAlert(80) { // internal_error
		t.Error("internal_error is not a client certificate alert")
	}
}
