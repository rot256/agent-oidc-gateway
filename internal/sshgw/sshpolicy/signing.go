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
	// ErrInvalidCommit is deliberately independent of the rejected payload bytes.
	ErrInvalidCommit = errors.New("invalid unsigned git commit payload")
	// ErrCommitIdentityMismatch means the author or committer differs from the configured identity.
	ErrCommitIdentityMismatch = errors.New("commit identity does not match configured identity")
)

// SignCommitResult is an armored SSHSIG and its authorizing grant.
type SignCommitResult struct {
	Signature string
	GrantID   string
}

// SignedCommit holds an armored SSHSIG signature and bounded audit metadata (§7).
type SignedCommit struct {
	Signature     string
	PayloadSHA256 string
	Tree          string
	Parents       []string // first maxAuditedParents in commit order
	ParentCount   int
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

// SignCommit validates and signs the exact unsigned commit bytes in the SSHSIG
// "git" namespace. It never signs tag objects or rewrites any payload bytes.
func SignCommit(signer ssh.Signer, name, email string, payload []byte) (*SignedCommit, error) {
	if err := CheckSignCommit(signer, payload); err != nil {
		return nil, err
	}
	tree, parents, parentCount, err := parseCommit(payload, name, email)
	if err != nil {
		return nil, err
	}
	sig, err := SignSSHSIG(signer, sshSigNamespaceGit, payload)
	if err != nil {
		return nil, err
	}

	sum := sha256.Sum256(payload)
	return &SignedCommit{
		Signature:     sig,
		PayloadSHA256: hex.EncodeToString(sum[:]),
		Tree:          tree,
		Parents:       parents,
		ParentCount:   parentCount,
	}, nil
}
