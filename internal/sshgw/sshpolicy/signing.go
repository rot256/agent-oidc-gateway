package sshpolicy

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"

	"filippo.io/edwards25519"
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
	// ErrInvalidEd25519Key indicates an Ed25519 public key is not a valid canonical curve point.
	ErrInvalidEd25519Key = errors.New("invalid ssh-ed25519 public key")
	// ErrSmallOrderEd25519Key indicates an Ed25519 public key is a small-order (torsion) point.
	ErrSmallOrderEd25519Key = errors.New("ssh-ed25519 public key is a small-order point")
)

// SignedCommit holds an armored SSHSIG signature and bounded audit metadata (§7).
type SignedCommit struct {
	Signature     string
	PayloadSHA256 string
	Tree          string
	Parents       []string // first maxAuditedParents in commit order
	ParentCount   int
}

// ParseSigningKey returns the configured signer and its authorized-key line.
// A blank, invalid or unsupported key yields a nil signer and an empty line.
func ParseSigningKey(key string) (ssh.Signer, string) {
	signer, err := parseSigningSigner(key)
	if err != nil || signer == nil {
		return nil, ""
	}
	return signer, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))
}

func parseSigningSigner(key string) (ssh.Signer, error) {
	if strings.TrimSpace(key) == "" {
		return nil, nil
	}
	keyBytes := []byte(key)
	signer, err := ssh.ParsePrivateKey(keyBytes)
	if err != nil {
		block, _ := pem.Decode(keyBytes)
		if keyType := unsupportedSigningKeyType(block); keyType != "" {
			return nil, fmt.Errorf("unsupported key type %q", keyType)
		}
		var passphraseMissing *ssh.PassphraseMissingError
		if errors.As(err, &passphraseMissing) || (block != nil && block.Type == "ENCRYPTED PRIVATE KEY") {
			return nil, errors.New("passphrase-protected private keys are not supported")
		}
		return nil, errors.New("not a valid SSH private key")
	}
	if _, err := signingKeyAlgorithm(signer.PublicKey()); err != nil {
		return nil, err
	}
	return signer, nil
}

// The SSH parser does not load DSA or security-key private keys. On parse
// failure, inspect format metadata only to name known unsupported types
// without leaking arbitrary key data in a config error.
func unsupportedSigningKeyType(block *pem.Block) string {
	const openSSHMagic = "openssh-key-v1\x00"
	if block == nil {
		return ""
	}
	switch block.Type {
	case "DSA PRIVATE KEY":
		return "ssh-dss"
	case "PRIVATE KEY": // PKCS#8
		var info struct {
			Version   int
			Algorithm pkix.AlgorithmIdentifier
		}
		dsaOID := asn1.ObjectIdentifier{1, 2, 840, 10040, 4, 1}
		if _, err := asn1.Unmarshal(block.Bytes, &info); err == nil && info.Algorithm.Algorithm.Equal(dsaOID) {
			return "ssh-dss"
		}
		return ""
	case "OPENSSH PRIVATE KEY":
	default:
		return ""
	}
	body, ok := bytes.CutPrefix(block.Bytes, []byte(openSSHMagic))
	if !ok {
		return ""
	}
	var envelope struct {
		Cipher, KDF, Options string
		NumKeys              uint32
		PublicKey            []byte
		PrivateBlock         []byte
	}
	if err := ssh.Unmarshal(body, &envelope); err != nil || envelope.NumKeys != 1 {
		return ""
	}
	var pub struct {
		Type string
		Rest []byte `ssh:"rest"`
	}
	if err := ssh.Unmarshal(envelope.PublicKey, &pub); err == nil {
		switch pub.Type {
		case "ssh-dss", ssh.KeyAlgoSKED25519, ssh.KeyAlgoSKECDSA256:
			return pub.Type
		}
	}
	return ""
}

// ValidateSigningPublicKey checks that pub uses an allowed commit-signing
// algorithm (non-small-order canonical Ed25519, ECDSA P-256/P-384/P-521, or
// RSA 3072..8192 bits).
func ValidateSigningPublicKey(pub ssh.PublicKey) error {
	_, err := signingKeyAlgorithm(pub)
	return err
}

func signingKeyAlgorithm(pub ssh.PublicKey) (string, error) {
	if pub == nil {
		return "", errors.New("missing signing public key")
	}
	switch keyType := pub.Type(); keyType {
	case ssh.KeyAlgoED25519:
		if err := validateEd25519PublicKey(pub); err != nil {
			return "", err
		}
		return keyType, nil
	case ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521:
		return keyType, nil
	case ssh.KeyAlgoRSA:
		const minRSABits, maxRSABits = 3072, 8192
		cryptoPub, ok := pub.(ssh.CryptoPublicKey)
		if !ok {
			return "", errors.New("cannot determine ssh-rsa key size")
		}
		key, ok := cryptoPub.CryptoPublicKey().(*rsa.PublicKey)
		if !ok || key == nil || key.N == nil {
			return "", errors.New("cannot determine ssh-rsa key size")
		}
		bits := key.N.BitLen()
		if bits < minRSABits {
			return "", fmt.Errorf("ssh-rsa key must be at least %d bits (got %d)", minRSABits, bits)
		}
		if bits > maxRSABits {
			return "", fmt.Errorf("ssh-rsa key must be at most %d bits (got %d)", maxRSABits, bits)
		}
		return ssh.KeyAlgoRSASHA512, nil
	default:
		return "", fmt.Errorf("unsupported key type %q", keyType)
	}
}

func validateEd25519PublicKey(pub ssh.PublicKey) error {
	cryptoPub, ok := pub.(ssh.CryptoPublicKey)
	if !ok {
		return ErrInvalidEd25519Key
	}
	raw, ok := cryptoPub.CryptoPublicKey().(ed25519.PublicKey)
	if !ok || len(raw) != ed25519.PublicKeySize {
		return ErrInvalidEd25519Key
	}
	pt, err := new(edwards25519.Point).SetBytes(raw)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidEd25519Key, err)
	}
	// Reject all 8 small-order (torsion) points, including the identity
	// (y = 1) and the all-zero encoding (order 4). Multiplying by the
	// cofactor 8 maps every torsion point to the identity and leaves every
	// point with a prime-order component non-identity.
	var cof edwards25519.Point
	cof.MultByCofactor(pt)
	if cof.Equal(edwards25519.NewIdentityPoint()) == 1 {
		return ErrSmallOrderEd25519Key
	}
	if !bytes.Equal(pt.Bytes(), raw) {
		return fmt.Errorf("%w: non-canonical encoding", ErrInvalidEd25519Key)
	}
	return nil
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
