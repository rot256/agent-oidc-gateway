package sshpolicy

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/ssh"
)

const (
	// MaxSignPayloadBytes caps commit signing payloads at 1 MiB (§7).
	MaxSignPayloadBytes = 1 << 20
	// MaxSSHSIGArmorBytes caps an armored SSHSIG response from the gateway.
	MaxSSHSIGArmorBytes = 64 << 10

	sshSigMagic        = "SSHSIG"
	sshSigVersion      = uint32(1)
	sshSigHashAlgo     = "sha512"
	sshSigNamespaceGit = "git"
	sshSigArmorBegin   = "-----BEGIN SSH SIGNATURE-----\n"
	sshSigArmorEnd     = "-----END SSH SIGNATURE-----\n"
	sshSigArmorLineLen = 70
)

// SignSSHSIG signs payload under namespace and returns an armored SSHSIG
// signature compatible with `ssh-keygen -Y sign` (OpenSSH PROTOCOL.sshsig).
func SignSSHSIG(signer ssh.Signer, namespace string, payload []byte) (string, error) {
	if signer == nil {
		return "", ErrSigningNotConfigured
	}
	pub := signer.PublicKey()
	algorithm, err := signingKeyAlgorithm(pub)
	if err != nil {
		return "", err
	}
	if namespace == "" {
		return "", errors.New("sshsig namespace must not be empty")
	}

	digest := sha512.Sum512(payload)

	// Message-to-sign per PROTOCOL.sshsig:
	//   byte[6] MAGIC_PREAMBLE ("SSHSIG")
	//   string  namespace
	//   string  reserved (empty)
	//   string  hash_algorithm ("sha512")
	//   string  H(message)
	var toSign []byte
	toSign = append(toSign, sshSigMagic...)
	toSign = appendSSHString(toSign, []byte(namespace))
	toSign = appendSSHString(toSign, nil)
	toSign = appendSSHString(toSign, []byte(sshSigHashAlgo))
	toSign = appendSSHString(toSign, digest[:])

	var sig *ssh.Signature
	if algorithm == ssh.KeyAlgoRSASHA512 {
		// Sign uses the ssh-rsa key format, which would select SHA-1.
		rsaSigner, ok := signer.(ssh.AlgorithmSigner)
		if !ok {
			return "", errors.New("ssh-rsa signer does not support rsa-sha2-512")
		}
		sig, err = rsaSigner.SignWithAlgorithm(rand.Reader, toSign, algorithm)
	} else {
		sig, err = signer.Sign(rand.Reader, toSign)
	}
	if err != nil {
		return "", fmt.Errorf("sign sshsig payload: %w", err)
	}
	if sig == nil || sig.Format != algorithm {
		return "", fmt.Errorf("sshsig signer did not return a %s signature", algorithm)
	}
	sigWire := ssh.Marshal(sig)

	// Signature blob per PROTOCOL.sshsig:
	//   byte[6] MAGIC_PREAMBLE ("SSHSIG")
	//   uint32  SIG_VERSION (1)
	//   string  publickey
	//   string  namespace
	//   string  reserved (empty)
	//   string  hash_algorithm ("sha512")
	//   string  signature
	var blob []byte
	blob = append(blob, sshSigMagic...)
	blob = binary.BigEndian.AppendUint32(blob, sshSigVersion)
	blob = appendSSHString(blob, pub.Marshal())
	blob = appendSSHString(blob, []byte(namespace))
	blob = appendSSHString(blob, nil)
	blob = appendSSHString(blob, []byte(sshSigHashAlgo))
	blob = appendSSHString(blob, sigWire)

	return armorSSHSIG(blob), nil
}

// VerifySSHSIG strictly parses and verifies a bounded armored SSHSIG signature
// against pub, namespace, and payload.
func VerifySSHSIG(pub ssh.PublicKey, namespace string, payload []byte, armoredSig string) error {
	if pub == nil {
		return errors.New("missing signing public key")
	}
	wantAlgo, err := signingKeyAlgorithm(pub)
	if err != nil {
		return err
	}
	if namespace == "" {
		return errors.New("sshsig namespace must not be empty")
	}
	if len(armoredSig) == 0 || len(armoredSig) > MaxSSHSIGArmorBytes {
		return errors.New("invalid SSHSIG signature size")
	}
	body, ok := strings.CutPrefix(armoredSig, sshSigArmorBegin)
	if !ok {
		return errors.New("missing SSHSIG armor header")
	}
	body, ok = strings.CutSuffix(body, sshSigArmorEnd)
	if !ok {
		return errors.New("missing SSHSIG armor footer")
	}
	if !strings.HasSuffix(body, "\n") {
		return errors.New("missing newline before SSHSIG armor footer")
	}
	var b64 strings.Builder
	b64.Grow(len(body))
	for line := range strings.SplitSeq(strings.TrimSuffix(body, "\n"), "\n") {
		if line == "" || strings.ContainsAny(line, "\r \t") {
			return errors.New("malformed SSHSIG armor")
		}
		b64.WriteString(line)
	}
	if b64.Len() == 0 {
		return errors.New("malformed SSHSIG armor")
	}
	blob, err := base64.StdEncoding.DecodeString(b64.String())
	if err != nil {
		return fmt.Errorf("decode SSHSIG armor: %w", err)
	}
	wire, ok := bytes.CutPrefix(blob, []byte(sshSigMagic))
	if !ok {
		return errors.New("missing SSHSIG magic preamble")
	}
	var envelope struct {
		Version   uint32
		PublicKey []byte
		Namespace string
		Reserved  string
		Hash      string
		Signature []byte
	}
	if err := ssh.Unmarshal(wire, &envelope); err != nil {
		return fmt.Errorf("parse SSHSIG envelope: %w", err)
	}
	if envelope.Version != sshSigVersion {
		return fmt.Errorf("unsupported SSHSIG version %d", envelope.Version)
	}
	if envelope.Namespace != namespace {
		return errors.New("SSHSIG namespace mismatch")
	}
	if envelope.Reserved != "" {
		return errors.New("unexpected non-empty SSHSIG reserved field")
	}
	embeddedPub, err := ssh.ParsePublicKey(envelope.PublicKey)
	if err != nil {
		return fmt.Errorf("parse SSHSIG public key: %w", err)
	}
	if embeddedPub.Type() != pub.Type() || !bytes.Equal(embeddedPub.Marshal(), pub.Marshal()) {
		return errors.New("SSHSIG public key does not match expected signing key")
	}

	var digest []byte
	switch envelope.Hash {
	case "sha512":
		sum := sha512.Sum512(payload)
		digest = sum[:]
	case "sha256":
		sum := sha256.Sum256(payload)
		digest = sum[:]
	default:
		return fmt.Errorf("unsupported SSHSIG hash algorithm %q", envelope.Hash)
	}

	var sig ssh.Signature
	if err := ssh.Unmarshal(envelope.Signature, &sig); err != nil {
		return fmt.Errorf("parse SSHSIG signature: %w", err)
	}
	if sig.Format != wantAlgo {
		return fmt.Errorf("SSHSIG signature algorithm %q does not match expected %q", sig.Format, wantAlgo)
	}

	var toSign []byte
	toSign = append(toSign, sshSigMagic...)
	toSign = appendSSHString(toSign, []byte(envelope.Namespace))
	toSign = appendSSHString(toSign, nil)
	toSign = appendSSHString(toSign, []byte(envelope.Hash))
	toSign = appendSSHString(toSign, digest)

	if err := pub.Verify(toSign, &sig); err != nil {
		return fmt.Errorf("verify SSHSIG signature: %w", err)
	}
	return nil
}

func appendSSHString(dst, val []byte) []byte {
	dst = binary.BigEndian.AppendUint32(dst, uint32(len(val)))
	return append(dst, val...)
}

func armorSSHSIG(blob []byte) string {
	encoded := base64.StdEncoding.EncodeToString(blob)
	var b strings.Builder
	b.Grow(len(sshSigArmorBegin) + len(encoded) + len(encoded)/sshSigArmorLineLen + 2 + len(sshSigArmorEnd))
	b.WriteString(sshSigArmorBegin)
	for len(encoded) > sshSigArmorLineLen {
		b.WriteString(encoded[:sshSigArmorLineLen])
		b.WriteByte('\n')
		encoded = encoded[sshSigArmorLineLen:]
	}
	if len(encoded) > 0 {
		b.WriteString(encoded)
		b.WriteByte('\n')
	}
	b.WriteString(sshSigArmorEnd)
	return b.String()
}
