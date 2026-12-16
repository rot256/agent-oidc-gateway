// Package localproxy provides per-invocation TLS for native tools and SDKs.
package localproxy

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

var ErrCA = errors.New("local proxy certificate lifetime has ended")

// Certificates issues all leaves for one invocation. The CA private key is
// used only here and neither returned nor written to disk.
func Certificates(now, until time.Time, domain string, hosts ...string) ([]byte, map[string]*tls.Certificate, error) {
	if !now.Before(until) {
		return nil, nil, ErrCA
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	root := &x509.Certificate{
		Subject:   pkix.Name{CommonName: "Baxter local proxy"},
		NotBefore: now.Add(-time.Minute), NotAfter: until,
		IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true,
		KeyUsage: x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		PermittedDNSDomainsCritical: true,
	}
	if domain == "" {
		root.PermittedIPRanges = []*net.IPNet{{IP: net.IPv4(127, 0, 0, 1).To4(), Mask: net.CIDRMask(32, 32)}}
		root.ExcludedDNSDomains = []string{""}
	} else {
		root.PermittedDNSDomains = []string{domain}
		root.ExcludedIPRanges = []*net.IPNet{
			{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)},
			{IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)},
		}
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
		if ip := net.ParseIP(host); ip != nil {
			leaf.DNSNames = nil
			leaf.IPAddresses = []net.IP{ip}
		}
		leafDER, err := x509.CreateCertificate(rand.Reader, leaf, issuer, leafKey.Public(), key)
		if err != nil {
			return nil, nil, err
		}
		leaves[host] = &tls.Certificate{Certificate: [][]byte{leafDER}, PrivateKey: leafKey}
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), leaves, nil
}
