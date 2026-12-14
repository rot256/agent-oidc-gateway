package wire

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"net"
	"time"
)

var ErrCA = errors.New("GitHub proxy certificate lifetime has ended")

// Certificates issues all leaves for one invocation. The CA private key is
// used only here and neither returned nor written to disk.
func Certificates(now, until time.Time) ([]byte, map[string]*tls.Certificate, error) {
	if !now.Before(until) {
		return nil, nil, ErrCA
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	root := &x509.Certificate{
		Subject:   pkix.Name{CommonName: "Gateway GitHub proxy"},
		NotBefore: now.Add(-time.Minute), NotAfter: until,
		IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true,
		KeyUsage: x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		PermittedDNSDomainsCritical: true, PermittedDNSDomains: []string{GitHost},
		ExcludedIPRanges: []*net.IPNet{
			{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)},
			{IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)},
		},
	}
	der, err := x509.CreateCertificate(rand.Reader, root, root, key.Public(), key)
	if err != nil {
		return nil, nil, err
	}
	issuer, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, err
	}
	leaves := make(map[string]*tls.Certificate, len(hosts))
	for _, host := range hosts {
		leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, nil, err
		}
		leaf := &x509.Certificate{
			NotBefore: root.NotBefore, NotAfter: until,
			DNSNames:    []string{host},
			KeyUsage:    x509.KeyUsageDigitalSignature,
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		leafDER, err := x509.CreateCertificate(rand.Reader, leaf, issuer, leafKey.Public(), key)
		if err != nil {
			return nil, nil, err
		}
		leaves[host] = &tls.Certificate{Certificate: [][]byte{leafDER}, PrivateKey: leafKey}
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), leaves, nil
}
