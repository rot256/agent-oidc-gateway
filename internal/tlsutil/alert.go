package tlsutil

import (
	"crypto/tls"
	"errors"
	"net"
	"reflect"
)

// tlsAlertType is crypto/tls's unexported type for an alert the peer sent.
// crypto/tls reports a received alert as a *net.OpError whose Err has this
// type; it has no exported form (tls.AlertError is only used for QUIC).
var tlsAlertType = func() reflect.Type {
	var a tls.AlertError
	return reflect.TypeOf(a)
}()

// PeerAlert returns the TLS alert the peer sent, if err reports one.
func PeerAlert(err error) (tls.AlertError, bool) {
	var opErr *net.OpError
	if !errors.As(err, &opErr) || opErr.Err == nil {
		return 0, false
	}
	t := reflect.TypeOf(opErr.Err)
	if t.PkgPath() != tlsAlertType.PkgPath() || t.Name() != "alert" || t.Kind() != reflect.Uint8 {
		return 0, false
	}
	return tls.AlertError(reflect.ValueOf(opErr.Err).Uint()), true
}

// IsClientCertificateAlert reports whether a is an alert a server sends
// when it does not accept the client certificate.
func IsClientCertificateAlert(a tls.AlertError) bool {
	switch a {
	case 42, // bad_certificate
		43,  // unsupported_certificate
		44,  // certificate_revoked
		45,  // certificate_expired
		46,  // certificate_unknown
		48,  // unknown_ca
		49,  // access_denied
		116: // certificate_required
		return true
	}
	return false
}
