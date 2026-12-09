package gwclient

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/tlsutil"
)

type opaqueError struct {
	msg string
	err error
}

func (e opaqueError) Error() string { return e.msg }
func (e opaqueError) Unwrap() error { return e.err }

func TestIsClientCertAlertUsesTypedErrorsNotMessageText(t *testing.T) {
	// Typed tls.AlertError drives the decision even when the outer error
	// message hides all TLS/alert text.
	if !isClientCertAlert(opaqueError{msg: "opaque transport failure", err: tls.AlertError(42)}) {
		t.Fatal("expected typed tls.AlertError(42) wrapped with opaque message to match")
	}
	if !isClientCertAlert(opaqueError{msg: "opaque", err: tls.AlertError(116)}) {
		t.Fatal("expected typed tls.AlertError(116) wrapped with opaque message to match")
	}

	// Non-client-cert alert code must not match even when the message text
	// claims "remote error: tls: bad certificate".
	if isClientCertAlert(opaqueError{msg: "remote error: tls: bad certificate", err: tls.AlertError(80)}) {
		t.Fatal("non-client-cert tls.AlertError(80) must not match based on message text")
	}

	// Plain string errors wrapped in net.OpError{Op: "remote error"} with exact
	// alert text must NOT match because they are not typed TLS alerts.
	fakeRemote := &net.OpError{Op: "remote error", Err: errors.New("tls: bad certificate")}
	if isClientCertAlert(fakeRemote) {
		t.Fatal("string-only error inside net.OpError must not match as a typed TLS alert")
	}
	if isClientCertAlert(errors.New("remote error: tls: bad certificate")) {
		t.Fatal("plain string error must not match as a typed TLS alert")
	}

	// Local server-certificate verification errors (x509 / tls / tlsutil) must
	// never classify as remote client-certificate alerts, even if wrapped
	// alongside a local tls.AlertError(42).
	localErrors := []struct {
		name string
		err  error
	}{
		{"tlsutil_server_pin", fmt.Errorf("%w: %w", tlsutil.ErrServerCertVerification, tls.AlertError(42))},
		{"tls_cert_verify", fmt.Errorf("%w: %w", &tls.CertificateVerificationError{Err: errors.New("bad pin")}, tls.AlertError(42))},
		{"x509_unknown_auth", fmt.Errorf("%w: %w", x509.UnknownAuthorityError{}, tls.AlertError(42))},
		{"x509_cert_invalid", fmt.Errorf("%w: %w", x509.CertificateInvalidError{Reason: x509.Expired}, tls.AlertError(42))},
		{"x509_hostname", fmt.Errorf("%w: %w", x509.HostnameError{Host: "gw.example"}, tls.AlertError(42))},
	}
	for _, tc := range localErrors {
		if isClientCertAlert(tc.err) {
			t.Fatalf("%s must not classify as a remote client-cert alert", tc.name)
		}
	}

	// Real TLS 1.3 handshake alert over TCP: Go's crypto/tls returns an
	// unexported crypto/tls.alert inside *net.OpError{Op: "remote error"}.
	realClientCertErr := runRealTLSHandshakeForAlert(t, true)
	if !isClientCertAlert(realClientCertErr) {
		t.Fatalf("expected real TCP client-cert alert %T (%v) to match", realClientCertErr, realClientCertErr)
	}
	wrappedReal := opaqueError{msg: "completely unrelated failure text", err: realClientCertErr}
	if !isClientCertAlert(wrappedReal) || !IsAuthenticationError(wrappedReal) {
		t.Fatalf("expected wrapped real TCP client-cert alert to match by type, not message")
	}

	realInternalErr := runRealTLSHandshakeForAlert(t, false)
	if isClientCertAlert(realInternalErr) {
		t.Fatalf("expected real TCP internal_error alert %T (%v) not to match", realInternalErr, realInternalErr)
	}
}

func runRealTLSHandshakeForAlert(t *testing.T, clientCertRejection bool) error {
	t.Helper()
	now := time.Now().UTC()
	makeCert := func(cn string, isCA bool, parent *x509.Certificate, parentKey *ecdsa.PrivateKey, eku x509.ExtKeyUsage) (tls.Certificate, *x509.Certificate, *ecdsa.PrivateKey) {
		t.Helper()
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(time.Now().UnixNano()),
			Subject:               pkix.Name{CommonName: cn},
			NotBefore:             now.Add(-time.Hour),
			NotAfter:              now.Add(time.Hour),
			BasicConstraintsValid: true,
			IsCA:                  isCA,
			KeyUsage:              x509.KeyUsageDigitalSignature,
		}
		if isCA {
			tmpl.KeyUsage |= x509.KeyUsageCertSign
		} else {
			tmpl.ExtKeyUsage = []x509.ExtKeyUsage{eku}
			if eku == x509.ExtKeyUsageServerAuth {
				tmpl.DNSNames = []string{"gw.example"}
			}
		}
		signerCert, signerKey := tmpl, key
		if parent != nil {
			signerCert, signerKey = parent, parentKey
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, signerCert, &key.PublicKey, signerKey)
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, parsed, key
	}

	serverTLS, _, _ := makeCert("gw.example", false, nil, nil, x509.ExtKeyUsageServerAuth)
	_, srvClientCA, _ := makeCert("client-ca", true, nil, nil, 0)
	_, wrongCA, wrongCAKey := makeCert("client-ca", true, nil, nil, 0)
	clientTLS, _, _ := makeCert("agent", false, wrongCA, wrongCAKey, x509.ExtKeyUsageClientAuth)

	clientPool := x509.NewCertPool()
	clientPool.AddCert(srvClientCA)

	srvCfg := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{serverTLS},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    clientPool,
	}
	if !clientCertRejection {
		srvCfg.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
			return nil, errors.New("boom")
		}
	}

	cConn, sConn := net.Pipe()
	defer cConn.Close()
	defer sConn.Close()

	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		srv := tls.Server(sConn, srvCfg)
		_ = srv.Handshake()
		_ = srv.Close()
	}()

	cli := tls.Client(cConn, &tls.Config{
		MinVersion:         tls.VersionTLS13,
		MaxVersion:         tls.VersionTLS13,
		ServerName:         "gw.example",
		InsecureSkipVerify: true,
		Certificates:       []tls.Certificate{clientTLS},
	})
	err := cli.Handshake()
	if err == nil {
		// In TLS 1.3 the server sends its post-Finished client-cert alert after
		// the client's Handshake() returns, so read to observe the alert.
		var buf [1]byte
		_, err = cli.Read(buf[:])
	}
	_ = cli.Close()
	<-srvDone
	if err == nil {
		t.Fatal("expected TLS handshake/read alert error, got nil")
	}
	return err
}
