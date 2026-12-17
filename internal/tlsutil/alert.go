package tlsutil

import (
	"crypto/tls"
	"errors"
	"net"
	"reflect"

	"github.com/quic-go/quic-go"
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
	// RFC 9001 section 4.8 encodes TLS alerts as CRYPTO_ERROR + alert.
	// Only peer errors count as a rejection of our enrollment.
	if e, ok := errors.AsType[*quic.TransportError](err); ok && e.Remote && e.ErrorCode >= 0x100 && e.ErrorCode <= 0x1ff {
		return tls.AlertError(e.ErrorCode - 0x100), true
	}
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
