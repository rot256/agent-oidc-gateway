package sshpolicy

import (
	"cmp"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/rot256/agent-oidc-gateway/internal/secret"
)

const maxSSHPublicKeyBytes = 16 << 10

var (
	// ErrSSHNotConfigured indicates the gateway has no SSH listener/CA configured.
	ErrSSHNotConfigured = errors.New("ssh is not configured")
	// ErrInvalidPublicKey indicates an invalid or unsupported SSH public key.
	ErrInvalidPublicKey = errors.New("invalid ssh public key")
	// ErrBoxNotFound indicates the requested SSH box or account is not configured.
	ErrBoxNotFound = errors.New("box or account not found")
)

// SSHCertificateResult holds an OpenSSH user certificate bound to a live session (§3a).
type SSHCertificateResult struct {
	Certificate string
	SessionID   string
	KeyID       string
	Principal   string
	ValidAfter  time.Time
	ValidBefore time.Time
}

// BoxCredentials holds upstream SSH connection details for a configured box account (§8).
type BoxCredentials struct {
	Box        string
	Account    string
	Addr       string
	HostKey    string
	PrivateKey secret.String
}

// ParseCASigner parses the session CA private key (any key type). It
// returns nil if the key is blank or does not parse; certificate issuance
// then reports ErrSSHNotConfigured.
func ParseCASigner(caKey string) ssh.Signer {
	var sshCASigner ssh.Signer
	if strings.TrimSpace(caKey) != "" {
		if signer, err := ssh.ParsePrivateKey([]byte(caKey)); err == nil {
			sshCASigner = signer
		}
	}
	return sshCASigner
}

// CheckIssueCertificate reports ErrSSHNotConfigured without a session CA
// and otherwise parses publicKey with ParsePublicKey; credservice checks
// these before authorizing the session.
func CheckIssueCertificate(caSigner ssh.Signer, publicKey string) (ssh.PublicKey, error) {
	if caSigner == nil {
		return nil, ErrSSHNotConfigured
	}
	return ParsePublicKey(publicKey)
}

// ParsePublicKey parses an agent's SSH public key in authorized_keys format
// for certificate issuance. A blank, oversized or unparsable key, a
// certificate and a DSA key are rejected with ErrInvalidPublicKey.
func ParsePublicKey(publicKey string) (ssh.PublicKey, error) {
	trimmed := strings.TrimSpace(publicKey)
	if trimmed == "" || len(trimmed) > maxSSHPublicKeyBytes {
		return nil, ErrInvalidPublicKey
	}
	// The SSH parser already rejects unsupported types such as DSA.
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(trimmed))
	if err != nil {
		return nil, ErrInvalidPublicKey
	}
	if _, isCert := pub.(*ssh.Certificate); isCert {
		return nil, fmt.Errorf("%w: certificates cannot be re-signed", ErrInvalidPublicKey)
	}
	return pub, nil
}

// IssueCertificate signs a user certificate for pub with the session CA,
// with key ID and sole principal sessionID, no extensions, a random serial,
// and validity from now (truncated to the second) until now plus idleLimit
// (60m if not positive), at least one second. It returns the result and the
// serial for the audit log.
func IssueCertificate(caSigner ssh.Signer, pub ssh.PublicKey, sessionID string, now time.Time, idleLimit time.Duration) (*SSHCertificateResult, uint64, error) {
	if idleLimit <= 0 {
		idleLimit = 60 * time.Minute
	}
	validAfter := now.Truncate(time.Second)
	validBefore := now.Add(idleLimit).Truncate(time.Second)
	if !validBefore.After(validAfter) {
		validBefore = validAfter.Add(time.Second)
	}

	var serialBuf [8]byte
	if _, err := rand.Read(serialBuf[:]); err != nil {
		return nil, 0, fmt.Errorf("generate ssh cert serial: %w", err)
	}
	serial := binary.BigEndian.Uint64(serialBuf[:])

	cert := &ssh.Certificate{
		Key:             pub,
		Serial:          serial,
		CertType:        ssh.UserCert,
		KeyId:           sessionID,
		ValidPrincipals: []string{sessionID},
		ValidAfter:      uint64(validAfter.Unix()),
		ValidBefore:     uint64(validBefore.Unix()),
		// Explicitly empty extensions: no pty, no port/agent/X11 forwarding, no user-rc.
		Permissions: ssh.Permissions{},
	}
	if err := cert.SignCert(rand.Reader, caSigner); err != nil {
		return nil, 0, fmt.Errorf("sign ssh certificate: %w", err)
	}

	certStr := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(cert)))
	return &SSHCertificateResult{
		Certificate: certStr,
		SessionID:   sessionID,
		KeyID:       sessionID,
		Principal:   sessionID,
		ValidAfter:  validAfter,
		ValidBefore: validBefore,
	}, serial, nil
}

// LookupBoxCredentials returns the upstream dial address, host key and
// account private key of a configured box account, or ErrBoxNotFound.
func LookupBoxCredentials(boxes map[string]BoxConfig, box, account string) (*BoxCredentials, error) {
	boxCfg, ok := boxes[box]
	if !ok {
		return nil, ErrBoxNotFound
	}
	acctCfg, ok := boxCfg.Accounts[account]
	if !ok {
		return nil, ErrBoxNotFound
	}
	return &BoxCredentials{
		Box:        box,
		Account:    account,
		Addr:       boxCfg.DialAddr(),
		HostKey:    boxCfg.HostKey,
		PrivateKey: acctCfg.Key,
	}, nil
}

// CatalogBoxes returns the box name -> configured account set map of the
// grants catalog. The map is never nil.
func CatalogBoxes(boxes map[string]BoxConfig) map[string]map[string]struct{} {
	out := make(map[string]map[string]struct{}, len(boxes))
	for boxName, box := range boxes {
		accts := make(map[string]struct{}, len(box.Accounts))
		for acct := range box.Accounts {
			accts[acct] = struct{}{}
		}
		out[boxName] = accts
	}
	return out
}

// BoxCapability describes a configured SSH box and its grantable accounts.
type BoxCapability struct {
	Name        string   `json:"name"`
	Host        string   `json:"host,omitempty"`
	Accounts    []string `json:"accounts"`
	Description string   `json:"description,omitempty"`
}

// BoxCapabilities describes the configured boxes for the capabilities
// listing, sorted by name with sorted accounts.
func BoxCapabilities(boxes map[string]BoxConfig) []BoxCapability {
	out := make([]BoxCapability, 0, len(boxes))
	for name, box := range boxes {
		accts := make([]string, 0, len(box.Accounts))
		for acct := range box.Accounts {
			accts = append(accts, acct)
		}
		slices.Sort(accts)
		out = append(out, BoxCapability{
			Name:        name,
			Host:        box.DialAddr(),
			Accounts:    accts,
			Description: box.Description,
		})
	}
	slices.SortFunc(out, func(a, b BoxCapability) int {
		return cmp.Compare(a.Name, b.Name)
	})
	return out
}
