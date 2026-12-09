// Package cfgval holds the YAML value types and field validators shared by
// the core configuration and the backend configuration packages, and
// CredentialSummary, the status-page credential row type that config and the
// backends' credential summaries return, with SSHKeyFingerprint for its
// fingerprint column. It imports no other gateway package.
package cfgval

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"math"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
	"golang.org/x/crypto/ssh"
)

// CredentialSummary describes a configured credential without exposing any secret value,
// prefix, or hash, for display on the owner status page (§10b).
type CredentialSummary struct {
	Name        string
	Type        string
	LoadedAt    time.Time
	Fingerprint string
}

// SSHKeyFingerprint returns the SHA256 fingerprint of the public half of an
// SSH private key for a CredentialSummary, or "" if the key does not parse.
func SSHKeyFingerprint(rawPrivateKey string) string {
	signer, err := ssh.ParsePrivateKey([]byte(rawPrivateKey))
	if err != nil {
		return ""
	}
	return ssh.FingerprintSHA256(signer.PublicKey())
}

// Duration is a time.Duration parsed from YAML strings like "12h" or "60m".
type Duration time.Duration

func (d *Duration) UnmarshalYAML(value *yaml.Node) error {
	if value.Kind != yaml.ScalarNode {
		return Check("duration must be a string scalar", errors.New("duration must be a string scalar"))
	}
	parsed, err := time.ParseDuration(strings.TrimSpace(value.Value))
	if err != nil {
		return Check("invalid duration", err)
	}
	*d = Duration(parsed)
	return nil
}

func (d Duration) Std() time.Duration {
	return time.Duration(d)
}

// ByteSize is a positive byte count parsed from YAML scalars like "50GiB" or "256MiB".
type ByteSize uint64

func (b *ByteSize) UnmarshalYAML(value *yaml.Node) error {
	if value.Kind != yaml.ScalarNode || value.Tag == "!!null" {
		return Check("byte size must be a scalar", errors.New("byte size must be a scalar"))
	}
	parsed, err := parseByteSize(strings.TrimSpace(value.Value))
	if err != nil {
		return err
	}
	if parsed == 0 {
		return Check("byte size must be positive", errors.New("byte size must be positive"))
	}
	if parsed > math.MaxInt64 {
		return Check("byte size overflow", errors.New("byte size overflow"))
	}
	*b = ByteSize(parsed)
	return nil
}

func parseByteSize(s string) (uint64, error) {
	if s == "" {
		return 0, Check("empty byte size", errors.New("empty byte size"))
	}
	suffixes := []struct {
		suffix string
		mult   uint64
	}{
		{"TiB", 1 << 40},
		{"GiB", 1 << 30},
		{"MiB", 1 << 20},
		{"KiB", 1 << 10},
		{"TB", 1000 * 1000 * 1000 * 1000},
		{"GB", 1000 * 1000 * 1000},
		{"MB", 1000 * 1000},
		{"KB", 1000},
		{"B", 1},
	}
	for _, entry := range suffixes {
		if strings.HasSuffix(s, entry.suffix) {
			numStr := strings.TrimSpace(strings.TrimSuffix(s, entry.suffix))
			n, err := strconv.ParseUint(numStr, 10, 64)
			if err != nil {
				return 0, Check("invalid byte size", err)
			}
			if n > ^uint64(0)/entry.mult {
				return 0, Check("byte size overflow", errors.New("byte size overflow"))
			}
			return n * entry.mult, nil
		}
	}
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return 0, Check("invalid byte size", err)
	}
	return n, nil
}

// ValidateCAPEM checks that raw is a non-empty PEM bundle of X.509 certificates.
func ValidateCAPEM(raw string) error {
	rest := []byte(strings.TrimSpace(raw))
	if len(rest) == 0 {
		return errors.New("empty CA PEM")
	}
	certCount := 0
	for len(rest) > 0 {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			return errors.New("invalid PEM data in CA")
		}
		if block.Type != "CERTIFICATE" {
			return Check("unexpected PEM block type in CA", errors.New("unexpected PEM block type in CA"))
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			return Check("invalid X.509 certificate in CA", err)
		}
		certCount++
		rest = bytes.TrimSpace(rest)
	}
	if certCount == 0 {
		return errors.New("CA PEM contains no certificates")
	}
	return nil
}

// ValidateHostPort requires value to be a non-empty host:port; field names it in errors.
func ValidateHostPort(field, value string) error {
	if strings.TrimSpace(value) == "" {
		return Required(field)
	}
	host, port, err := net.SplitHostPort(value)
	if err != nil || host == "" || port == "" {
		msg := fmt.Sprintf("config: %s must be host:port", field)
		return Check(msg, errors.New(msg))
	}
	return nil
}

// ValidateHTTPSOrigin requires raw to be an exact https://host[:port] origin.
func ValidateHTTPSOrigin(field, raw string) error {
	if strings.TrimSpace(raw) == "" {
		return Required(field)
	}
	u, err := url.Parse(raw)
	if err != nil {
		msg := fmt.Sprintf("config: %s must be an exact https://host[:port] origin", field)
		return Check(msg, err)
	}
	if u.Scheme != "https" || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		msg := fmt.Sprintf("config: %s must be an exact https://host[:port] origin", field)
		return Check(msg, errors.New(msg))
	}
	return nil
}
