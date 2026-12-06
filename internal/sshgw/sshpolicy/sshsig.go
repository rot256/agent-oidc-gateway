package sshpolicy

import (
	"crypto/rand"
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
