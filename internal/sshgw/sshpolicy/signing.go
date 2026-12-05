package sshpolicy

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"

	"golang.org/x/crypto/ssh"
)

var (
	// ErrSigningNotConfigured indicates the gateway has no SSH commit-signing key configured.
	ErrSigningNotConfigured = errors.New("commit signing is not configured")
	// ErrPayloadTooLarge indicates a commit-signing payload exceeded MaxSignPayloadBytes.
	ErrPayloadTooLarge = errors.New("signing payload exceeds maximum size")
)

// SignCommitResult holds an armored SSHSIG signature and non-secret audit metadata (§7).
type SignCommitResult struct {
	Signature     string
	GrantID       string
	PayloadBytes  int
	PayloadSHA256 string
}

// ParseSigningKey parses the commit-signing private key and returns its
// signer and the authorized-key line of its public half. Only an Ed25519
// key is accepted; a blank, unparsable or other key yields a nil signer and
// an empty public key, which means signing is not configured.
func ParseSigningKey(key string) (ssh.Signer, string) {
	var (
		signingSigner ssh.Signer
		signingPubKey string
	)
	if strings.TrimSpace(key) != "" {
		if signer, err := ssh.ParsePrivateKey([]byte(key)); err == nil && signer.PublicKey().Type() == ssh.KeyAlgoED25519 {
			signingSigner = signer
			signingPubKey = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))
		}
	}
	return signingSigner, signingPubKey
}

// CheckSignCommit reports ErrSigningNotConfigured without a signing key and
// ErrPayloadTooLarge for a payload over MaxSignPayloadBytes; credservice
// checks these before authorizing the session.
func CheckSignCommit(signer ssh.Signer, payload []byte) error {
	if signer == nil {
		return ErrSigningNotConfigured
	}
	if len(payload) > MaxSignPayloadBytes {
		return ErrPayloadTooLarge
	}
	return nil
}

// SignCommit signs a git commit or tag payload with the signing key in the
// "git" namespace and returns the armored signature with the grant ID and
// the payload's size and SHA-256 for the audit log.
func SignCommit(signer ssh.Signer, grantID string, payload []byte) (*SignCommitResult, error) {
	sig, err := SignSSHSIG(signer, sshSigNamespaceGit, payload)
	if err != nil {
		return nil, err
	}

	sum := sha256.Sum256(payload)
	payloadSHA256 := hex.EncodeToString(sum[:])

	return &SignCommitResult{
		Signature:     sig,
		GrantID:       grantID,
		PayloadBytes:  len(payload),
		PayloadSHA256: payloadSHA256,
	}, nil
}
