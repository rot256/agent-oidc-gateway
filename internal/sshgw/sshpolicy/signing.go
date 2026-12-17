package sshpolicy

import (
	"bytes"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/ssh"
)

var (
	// ErrSigningNotConfigured indicates Baxter has no SSH signing key configured.
	ErrSigningNotConfigured = errors.New("commit signing is not configured")
	// ErrPayloadTooLarge indicates a signing payload exceeded MaxSignPayloadBytes.
	ErrPayloadTooLarge = errors.New("signing payload exceeds maximum size")
	// ErrInvalidCommit is deliberately independent of the rejected payload bytes.
	ErrInvalidCommit = errors.New("invalid unsigned git commit payload")
	// ErrCommitIdentityMismatch means the author or committer differs from the configured identity.
	ErrCommitIdentityMismatch = errors.New("commit identity does not match configured identity")
	// ErrInvalidTag is deliberately independent of the rejected payload bytes.
	ErrInvalidTag = errors.New("invalid unsigned git tag payload")
	// ErrTagIdentityMismatch means the tagger differs from the configured identity.
	ErrTagIdentityMismatch = errors.New("tagger identity does not match configured identity")
)

const (
	RouteSignCommit = "/gw/v1/sign/commit"
	RouteSignTag    = "/gw/v1/sign/tag"
)

// SignExit is the local signing helper's status. The client maps structured
// API errors to these codes without parsing human-readable output.
//
// Structured refusal codes start at 64 (sysexits range) so generic failures
// (exit 1) and shell conventions (126/127/128+) remain distinct.
type SignExit uint32

const (
	// SignExitOK indicates signing succeeded and stdout holds the SSHSIG armor.
	SignExitOK SignExit = 0
	// SignExitRefused indicates signing failed for a reason without a narrower
	// structured exit code (for example session ended, config changed, or I/O error).
	SignExitRefused SignExit = 1
	// SignExitGrantMissing indicates the session lacks the required sign:commit
	// or sign:tag grant (including policy refusal, missing intent, or non-approved
	// implicit auto-decision).
	SignExitGrantMissing SignExit = 64
	// SignExitRateLimited indicates the automatic decider rate limit was reached
	// while evaluating the signing request.
	SignExitRateLimited SignExit = 65
	// SignExitIdentityMismatch indicates the commit author/committer or tagger
	// does not match Baxter's configured commit identity.
	SignExitIdentityMismatch SignExit = 66
	// SignExitNotConfigured indicates Baxter has no SSH signing key configured.
	SignExitNotConfigured SignExit = 67
	// SignExitInvalidPayload indicates the signing payload is malformed,
	// already signed, or exceeds MaxSignPayloadBytes.
	SignExitInvalidPayload SignExit = 68
)

// String returns a short stable name for the sign@ exit status.
func (e SignExit) String() string {
	switch e {
	case SignExitOK:
		return "ok"
	case SignExitRefused:
		return "refused"
	case SignExitGrantMissing:
		return "grant_missing"
	case SignExitRateLimited:
		return "rate_limited"
	case SignExitIdentityMismatch:
		return "identity_mismatch"
	case SignExitNotConfigured:
		return "not_configured"
	case SignExitInvalidPayload:
		return "invalid_payload"
	default:
		return fmt.Sprintf("unknown(%d)", uint32(e))
	}
}

// SignedCommit holds an armored SSHSIG signature and bounded audit metadata (§7).
type SignedCommit struct {
	Signature     string
	PayloadSHA256 string
	ParentCount   int
}

// SignedTag holds an armored SSHSIG signature and bounded audit metadata for an
// annotated Git tag. ObjectType is one of "commit", "tree", "blob", or "tag".
type SignedTag struct {
	Signature     string
	PayloadSHA256 string
	ObjectType    string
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
// algorithm (Ed25519, ECDSA P-256/P-384/P-521, or RSA 3072..8192 bits).
func ValidateSigningPublicKey(pub ssh.PublicKey) error {
	_, err := signingKeyAlgorithm(pub)
	return err
}

func signingKeyAlgorithm(pub ssh.PublicKey) (string, error) {
	if pub == nil {
		return "", errors.New("missing signing public key")
	}
	switch keyType := pub.Type(); keyType {
	case ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521:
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

// CheckSignPayload reports ErrSigningNotConfigured without a signing key and
// ErrPayloadTooLarge for a payload over MaxSignPayloadBytes; credservice
// checks these before authorizing the session.
func CheckSignPayload(signer ssh.Signer, payload []byte) error {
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
	if err := CheckSignPayload(signer, payload); err != nil {
		return nil, err
	}
	parentCount, err := parseCommit(payload, name, email)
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
		ParentCount:   parentCount,
	}, nil
}

// SignTag validates and signs the exact unsigned annotated tag bytes in the
// SSHSIG "git" namespace. It never signs commit objects or rewrites any payload
// bytes.
func SignTag(signer ssh.Signer, name, email string, payload []byte) (*SignedTag, error) {
	if err := CheckSignPayload(signer, payload); err != nil {
		return nil, err
	}
	objectType, err := parseTag(payload, name, email)
	if err != nil {
		return nil, err
	}
	sig, err := SignSSHSIG(signer, sshSigNamespaceGit, payload)
	if err != nil {
		return nil, err
	}

	sum := sha256.Sum256(payload)
	return &SignedTag{
		Signature:     sig,
		PayloadSHA256: hex.EncodeToString(sum[:]),
		ObjectType:    objectType,
	}, nil
}
