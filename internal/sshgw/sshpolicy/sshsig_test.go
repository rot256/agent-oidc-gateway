package sshpolicy

import (
	"bytes"
	"crypto"
	//lint:ignore SA1019 Generate a legacy DSA key only to test rejection.
	"crypto/dsa"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha512"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"
)

const testCommitPayload = "tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\nauthor Alice Example <alice@example.com> 1700000000 +0000\ncommitter Alice Example <alice@example.com> 1700000000 +0000\n\ntest commit\n"

var (
	testRSA3072 = sync.OnceValues(func() (*rsa.PrivateKey, error) { return rsa.GenerateKey(rand.Reader, 3072) })
	testRSA2048 = sync.OnceValues(func() (*rsa.PrivateKey, error) { return rsa.GenerateKey(rand.Reader, 2048) })
)

func TestSignSSHSIG_MatchesSSHKeygenByteForByte(t *testing.T) {
	sshKeygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Fatalf("ssh-keygen binary is required: %v", err)
	}
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rsaKey, err := testRSA3072()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		key  crypto.Signer
	}{
		{"ed25519", edKey},
		{"rsa-3072", rsaKey},
	} {
		t.Run(tc.name, func(t *testing.T) {
			testSignSSHSIGMatchesSSHKeygen(t, sshKeygen, tc.key)
		})
	}
}

func testSignSSHSIGMatchesSSHKeygen(t *testing.T, sshKeygen string, key crypto.Signer) {
	t.Helper()
	privPEM := []byte(signingTestPEM(t, key))
	signer, err := ssh.ParsePrivateKey(privPEM)
	if err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	pubAuth := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))

	dir := t.TempDir()
	keyFile := filepath.Join(dir, "signing_key")
	if err := os.WriteFile(keyFile, privPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name    string
		payload []byte
	}{
		{"empty", []byte{}},
		{"commit_object", []byte(testCommitPayload)},
		{"binary", []byte{0x00, 0x01, 0x02, 0xff, 0xfe, '\r', '\n', 0x7f}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := SignSSHSIG(signer, sshSigNamespaceGit, tc.payload)
			if err != nil {
				t.Fatalf("SignSSHSIG: %v", err)
			}

			payloadPath := filepath.Join(dir, tc.name+".payload")
			if err := os.WriteFile(payloadPath, tc.payload, 0o600); err != nil {
				t.Fatal(err)
			}
			cmdSign := exec.CommandContext(t.Context(), sshKeygen, "-Y", "sign", "-n", "git", "-f", keyFile, payloadPath)
			if out, err := cmdSign.CombinedOutput(); err != nil {
				t.Fatalf("ssh-keygen -Y sign failed: %v\n%s", err, string(out))
			}
			wantBytes, err := os.ReadFile(payloadPath + ".sig")
			if err != nil {
				t.Fatal(err)
			}
			if got != string(wantBytes) {
				t.Fatalf("SignSSHSIG armor mismatch with ssh-keygen -Y sign:\ngot:\n%s\nwant:\n%s", got, string(wantBytes))
			}

			verifySSHSIGWithOpenSSH(t, pubAuth, tc.payload, got)
		})
	}
}

func TestSigningRSAUpperBound(t *testing.T) {
	for _, tc := range []struct {
		bits int
		want string
	}{
		{8192, ""},
		{8193, "ssh-rsa key must be at most 8192 bits (got 8193)"},
	} {
		t.Run(fmt.Sprint(tc.bits), func(t *testing.T) {
			// The policy only inspects the modulus size. No expensive private key is needed.
			n := new(big.Int).SetBit(big.NewInt(1), tc.bits-1, 1)
			pub, err := ssh.NewPublicKey(&rsa.PublicKey{N: n, E: 65537})
			if err != nil {
				t.Fatal(err)
			}
			algorithm, err := signingKeyAlgorithm(pub)
			if tc.want == "" {
				if err != nil || algorithm != ssh.KeyAlgoRSASHA512 {
					t.Fatalf("algorithm = %q, err = %v, want %q", algorithm, err, ssh.KeyAlgoRSASHA512)
				}
			} else if err == nil || err.Error() != tc.want {
				t.Fatalf("size error = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestCommitSigningKeyTypes(t *testing.T) {
	cases := []struct {
		keyType, signatureFormat string
		curve                    elliptic.Curve
	}{
		{ssh.KeyAlgoED25519, ssh.KeyAlgoED25519, nil},
		{ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA256, elliptic.P256()},
		{ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA384, elliptic.P384()},
		{ssh.KeyAlgoECDSA521, ssh.KeyAlgoECDSA521, elliptic.P521()},
		{ssh.KeyAlgoRSA, ssh.KeyAlgoRSASHA512, nil},
	}
	for _, tc := range cases {
		t.Run(tc.keyType, func(t *testing.T) {
			var priv crypto.Signer
			var err error
			switch {
			case tc.curve != nil:
				priv, err = ecdsa.GenerateKey(tc.curve, rand.Reader)
			case tc.keyType == ssh.KeyAlgoRSA:
				priv, err = testRSA3072()
			default:
				_, priv, err = ed25519.GenerateKey(rand.Reader)
			}
			if err != nil {
				t.Fatal(err)
			}
			key := signingTestPEM(t, priv)
			if err := ValidateSigning(SigningConfig{Key: key}); err != nil {
				t.Fatal(err)
			}
			signer, authorizedKey := ParseSigningKey(key)
			if signer == nil {
				t.Fatal("ParseSigningKey returned no signer")
			}
			pub, err := ssh.NewPublicKey(priv.Public())
			if err != nil {
				t.Fatal(err)
			}
			if want := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))); authorizedKey != want {
				t.Fatalf("authorized key = %q, want %q", authorizedKey, want)
			}
			payload := []byte(testCommitPayload)
			commit, err := SignCommit(signer, "Alice Example", "alice@example.com", payload)
			if err != nil {
				t.Fatal(err)
			}
			verifyCommitSSHSIG(t, pub, payload, commit.Signature, tc.signatureFormat)
			t.Run("ssh-keygen", func(t *testing.T) {
				verifySSHSIGWithOpenSSH(t, authorizedKey, payload, commit.Signature)
			})
			if tc.keyType == ssh.KeyAlgoRSA {
				// Hide SignWithAlgorithm and ensure we don't fall back to Sign.
				plainSigner := struct{ ssh.Signer }{signer}
				if sig, err := SignSSHSIG(plainSigner, "git", payload); sig != "" || err == nil || !strings.Contains(err.Error(), "rsa-sha2-512") {
					t.Fatalf("RSA without explicit algorithm support: signature returned=%t, error=%v", sig != "", err)
				}
			}
		})
	}
}

func TestSigningKeyRejections(t *testing.T) {
	shortRSA, err := testRSA2048()
	if err != nil {
		t.Fatal(err)
	}
	shortSigner, err := ssh.NewSignerFromKey(shortRSA)
	if err != nil {
		t.Fatal(err)
	}
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	skWire := ssh.Marshal(struct {
		Type        string
		Key         []byte
		Application string
	}{ssh.KeyAlgoSKED25519, edPub, "ssh:"})
	skPub, err := ssh.ParsePublicKey(skWire)
	if err != nil {
		t.Fatal(err)
	}
	dsaWire := ssh.Marshal(struct{ Type string }{"ssh-dss"})
	for _, tc := range []struct {
		name, key, want string
		signer          ssh.Signer
	}{
		{"RSA-2048", signingTestPEM(t, shortRSA), "ssh-rsa key must be at least 3072 bits (got 2048)", shortSigner},
		{"DSA-OpenSSH", unsupportedOpenSSHTestKey("ssh-dss", dsaWire), `unsupported key type "ssh-dss"`, nil},
		{"DSA-PKCS8", dsaSigningTestPEM(t), `unsupported key type "ssh-dss"`, nil},
		{"security-key", unsupportedOpenSSHTestKey(ssh.KeyAlgoSKED25519, skWire), `unsupported key type "sk-ssh-ed25519@openssh.com"`, publicOnlyTestSigner{key: skPub}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := ValidateSigning(SigningConfig{Key: tc.key}); err == nil || err.Error() != "config: signing.key: "+tc.want {
				t.Fatalf("ValidateSigning error = %v, want %q", err, tc.want)
			}
			if signer, key := ParseSigningKey(tc.key); signer != nil || key != "" {
				t.Fatal("ParseSigningKey accepted a rejected key")
			}
			if tc.signer != nil {
				if sig, err := SignSSHSIG(tc.signer, "git", nil); sig != "" || err == nil || err.Error() != tc.want {
					t.Fatalf("SignSSHSIG: signature returned=%t, error=%v, want %q", sig != "", err, tc.want)
				}
			}
		})
	}
}

func dsaSigningTestPEM(t *testing.T) string {
	t.Helper()
	var key dsa.PrivateKey
	if err := dsa.GenerateParameters(&key.Parameters, rand.Reader, dsa.L1024N160); err != nil {
		t.Fatal(err)
	}
	if err := dsa.GenerateKey(&key, rand.Reader); err != nil {
		t.Fatal(err)
	}
	params, err := asn1.Marshal(struct{ P, Q, G *big.Int }{key.P, key.Q, key.G})
	if err != nil {
		t.Fatal(err)
	}
	private, err := asn1.Marshal(key.X)
	if err != nil {
		t.Fatal(err)
	}
	der, err := asn1.Marshal(struct {
		Version    int
		Algorithm  pkix.AlgorithmIdentifier
		PrivateKey []byte
	}{0, pkix.AlgorithmIdentifier{
		Algorithm:  asn1.ObjectIdentifier{1, 2, 840, 10040, 4, 1},
		Parameters: asn1.RawValue{FullBytes: params},
	}, private})
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

type publicOnlyTestSigner struct {
	ssh.Signer // No signing capability. Rejected keys must never reach Sign.
	key        ssh.PublicKey
}

func (s publicOnlyTestSigner) PublicKey() ssh.PublicKey { return s.key }

// OpenSSH envelope with the unsupported key type and no usable private key.
func unsupportedOpenSSHTestKey(keyType string, pub []byte) string {
	private := ssh.Marshal(struct {
		Check1, Check2 uint32
		Type           string
	}{0, 0, keyType})
	header := ssh.Marshal(struct {
		Cipher, KDF, Options string
		NumKeys              uint32
		Public, Private      []byte
	}{"none", "none", "", 1, pub, private})
	return string(pem.EncodeToMemory(&pem.Block{
		Type: "OPENSSH PRIVATE KEY", Bytes: append([]byte("openssh-key-v1\x00"), header...),
	}))
}

func signingTestPEM(t *testing.T, key crypto.Signer) string {
	t.Helper()
	block, err := ssh.MarshalPrivateKey(key, "")
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(block))
}

func verifyCommitSSHSIG(t *testing.T, pub ssh.PublicKey, payload []byte, armored, format string) {
	t.Helper()
	encoded, begin := strings.CutPrefix(armored, "-----BEGIN SSH SIGNATURE-----\n")
	encoded, end := strings.CutSuffix(encoded, "-----END SSH SIGNATURE-----\n")
	if !begin || !end {
		t.Fatal("missing SSHSIG armor")
	}
	blob, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatal(err)
	}
	wire, ok := bytes.CutPrefix(blob, []byte("SSHSIG"))
	if !ok {
		t.Fatal("missing SSHSIG preamble")
	}
	var envelope struct {
		Version                   uint32
		PublicKey                 []byte
		Namespace, Reserved, Hash string
		Signature                 []byte
	}
	if err := ssh.Unmarshal(wire, &envelope); err != nil {
		t.Fatal(err)
	}
	if envelope.Version != 1 || envelope.Namespace != "git" || envelope.Reserved != "" || envelope.Hash != "sha512" {
		t.Fatal("unexpected SSHSIG version, namespace, reserved value, or hash")
	}
	if !bytes.Equal(envelope.PublicKey, pub.Marshal()) {
		t.Fatal("SSHSIG embeds the wrong key")
	}
	var sig ssh.Signature
	if err := ssh.Unmarshal(envelope.Signature, &sig); err != nil {
		t.Fatal(err)
	}
	if sig.Format != format {
		t.Fatalf("signature format = %q, want %q", sig.Format, format)
	}
	digest := sha512.Sum512(payload)
	message := ssh.Marshal(struct {
		Namespace, Reserved, Hash string
		Digest                    []byte
	}{"git", "", "sha512", digest[:]})
	if err := pub.Verify(append([]byte("SSHSIG"), message...), &sig); err != nil {
		t.Fatalf("Go verification failed: %v", err)
	}
}

func verifySSHSIGWithOpenSSH(t *testing.T, authorizedKey string, payload []byte, armored string) {
	t.Helper()
	sshKeygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Fatalf("ssh-keygen binary is required: %v", err)
	}
	dir := t.TempDir()
	allowedSigners := filepath.Join(dir, "allowed_signers")
	if err := os.WriteFile(allowedSigners, []byte("alice@example.com "+authorizedKey+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sigPath := filepath.Join(dir, "commit.sig")
	if err := os.WriteFile(sigPath, []byte(armored), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), sshKeygen, "-Y", "verify", "-f", allowedSigners, "-I", "alice@example.com", "-n", "git", "-s", sigPath)
	cmd.Stdin = bytes.NewReader(payload)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen -Y verify rejected signature: %v\n%s", err, out)
	}
}

func TestVerifySSHSIG(t *testing.T) {
	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edSigner, err := ssh.NewSignerFromKey(edPriv)
	if err != nil {
		t.Fatal(err)
	}
	_, otherPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherSigner, err := ssh.NewSignerFromKey(otherPriv)
	if err != nil {
		t.Fatal(err)
	}
	rsaKey, err := testRSA3072()
	if err != nil {
		t.Fatal(err)
	}
	rsaSigner, err := ssh.NewSignerFromKey(rsaKey)
	if err != nil {
		t.Fatal(err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecSigner, err := ssh.NewSignerFromKey(ecKey)
	if err != nil {
		t.Fatal(err)
	}

	payload := []byte(testCommitPayload)
	for _, tc := range []struct {
		name   string
		signer ssh.Signer
	}{
		{"ed25519", edSigner},
		{"ecdsa-p256", ecSigner},
		{"rsa-3072", rsaSigner},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sig, err := SignSSHSIG(tc.signer, sshSigNamespaceGit, payload)
			if err != nil {
				t.Fatalf("SignSSHSIG: %v", err)
			}
			if err := VerifySSHSIG(tc.signer.PublicKey(), sshSigNamespaceGit, payload, sig); err != nil {
				t.Fatalf("VerifySSHSIG valid: %v", err)
			}
			if err := VerifySSHSIG(otherSigner.PublicKey(), sshSigNamespaceGit, payload, sig); err == nil {
				t.Fatal("VerifySSHSIG accepted wrong key")
			}
			if err := VerifySSHSIG(tc.signer.PublicKey(), "file", payload, sig); err == nil {
				t.Fatal("VerifySSHSIG accepted wrong namespace")
			}
			tampered := append([]byte(nil), payload...)
			tampered[len(tampered)-2] ^= 0x01
			if err := VerifySSHSIG(tc.signer.PublicKey(), sshSigNamespaceGit, tampered, sig); err == nil {
				t.Fatal("VerifySSHSIG accepted tampered payload")
			}
			if err := VerifySSHSIG(tc.signer.PublicKey(), sshSigNamespaceGit, payload, sig+"extra"); err == nil {
				t.Fatal("VerifySSHSIG accepted trailing bytes")
			}
			noNewlineBeforeEnd := strings.Replace(sig, "\n-----END SSH SIGNATURE-----\n", "-----END SSH SIGNATURE-----\n", 1)
			if err := VerifySSHSIG(tc.signer.PublicKey(), sshSigNamespaceGit, payload, noNewlineBeforeEnd); err == nil {
				t.Fatal("VerifySSHSIG accepted missing newline before footer")
			}
			emptyLineInBody := strings.Replace(sig, "-----BEGIN SSH SIGNATURE-----\n", "-----BEGIN SSH SIGNATURE-----\n\n", 1)
			if err := VerifySSHSIG(tc.signer.PublicKey(), sshSigNamespaceGit, payload, emptyLineInBody); err == nil {
				t.Fatal("VerifySSHSIG accepted empty line in armor body")
			}
		})
	}

	an, ae, cn, ce, err := ValidateCommitStructure(payload)
	if err != nil || an != "Alice Example" || ae != "alice@example.com" || cn != "Alice Example" || ce != "alice@example.com" {
		t.Fatalf("ValidateCommitStructure valid = (%q,%q,%q,%q,%v)", an, ae, cn, ce, err)
	}
	if _, _, _, _, err := ValidateCommitStructure([]byte("object 4b825dc642cb6eb9a060e54bf8d69288fbee4904\ntype commit\ntag v1\n\nmsg\n")); err != ErrInvalidCommit {
		t.Fatalf("ValidateCommitStructure tag = %v, want ErrInvalidCommit", err)
	}

	if err := ValidateCommitPayload(payload, "Alice Example", "alice@example.com"); err != nil {
		t.Fatalf("ValidateCommitPayload valid: %v", err)
	}
	if err := ValidateCommitPayload(payload, "Bob Example", "alice@example.com"); err != ErrCommitIdentityMismatch {
		t.Fatalf("ValidateCommitPayload wrong identity = %v, want ErrCommitIdentityMismatch", err)
	}
	if err := ValidateCommitPayload([]byte("object 4b825dc642cb6eb9a060e54bf8d69288fbee4904\ntype commit\ntag v1\n\nmsg\n"), "Alice Example", "alice@example.com"); err != ErrInvalidCommit {
		t.Fatalf("ValidateCommitPayload tag = %v, want ErrInvalidCommit", err)
	}
}

func TestValidateSigningPublicKeyEd25519(t *testing.T) {
	generatedPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name    string
		rawHex  string
		raw     ed25519.PublicKey
		wantErr error
	}{
		// All 8 canonical small-order (torsion) points on Ed25519.
		{
			name:    "order-1 identity (y=1)",
			rawHex:  "0100000000000000000000000000000000000000000000000000000000000000",
			wantErr: ErrSmallOrderEd25519Key,
		},
		{
			name:    "order-2 (y=p-1)",
			rawHex:  "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
			wantErr: ErrSmallOrderEd25519Key,
		},
		{
			name:    "order-4 all-zero (y=0, sign=0)",
			rawHex:  "0000000000000000000000000000000000000000000000000000000000000000",
			wantErr: ErrSmallOrderEd25519Key,
		},
		{
			name:    "order-4 negated (y=0, sign=1)",
			rawHex:  "0000000000000000000000000000000000000000000000000000000000000080",
			wantErr: ErrSmallOrderEd25519Key,
		},
		{
			name:    "order-8 point 1",
			rawHex:  "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
			wantErr: ErrSmallOrderEd25519Key,
		},
		{
			name:    "order-8 point 2",
			rawHex:  "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
			wantErr: ErrSmallOrderEd25519Key,
		},
		{
			name:    "order-8 point 3",
			rawHex:  "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
			wantErr: ErrSmallOrderEd25519Key,
		},
		{
			name:    "order-8 point 4",
			rawHex:  "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
			wantErr: ErrSmallOrderEd25519Key,
		},
		// Non-canonical encodings of small-order points.
		{
			name:    "non-canonical identity (y=1, sign=1)",
			rawHex:  "0100000000000000000000000000000000000000000000000000000000000080",
			wantErr: ErrSmallOrderEd25519Key,
		},
		{
			name:    "non-canonical order-2 (y=p-1, sign=1)",
			rawHex:  "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
			wantErr: ErrSmallOrderEd25519Key,
		},
		{
			name:    "non-canonical order-4 (y=p)",
			rawHex:  "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
			wantErr: ErrSmallOrderEd25519Key,
		},
		{
			name:    "non-canonical identity (y=p+1)",
			rawHex:  "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
			wantErr: ErrSmallOrderEd25519Key,
		},
		// Off-curve and non-canonical non-small-order encodings.
		{
			name:    "off-curve point (y=2)",
			rawHex:  "0200000000000000000000000000000000000000000000000000000000000000",
			wantErr: ErrInvalidEd25519Key,
		},
		{
			name:    "non-canonical prime-order point (y=p+3)",
			rawHex:  "f0ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
			wantErr: ErrInvalidEd25519Key,
		},
		// Valid canonical non-small-order keys.
		{
			name:   "valid canonical point (y=3)",
			rawHex: "0300000000000000000000000000000000000000000000000000000000000000",
		},
		{
			name: "generated ed25519 key",
			raw:  generatedPub,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := tc.raw
			if tc.rawHex != "" {
				var err error
				raw, err = hex.DecodeString(tc.rawHex)
				if err != nil {
					t.Fatal(err)
				}
			}
			pub, err := ssh.NewPublicKey(ed25519.PublicKey(raw))
			if err != nil {
				t.Fatalf("ssh.NewPublicKey: %v", err)
			}
			err = ValidateSigningPublicKey(pub)
			if tc.wantErr == nil {
				if err != nil {
					t.Fatalf("ValidateSigningPublicKey(%s) = %v, want nil", tc.name, err)
				}
				return
			}
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("ValidateSigningPublicKey(%s) = %v, want %v", tc.name, err, tc.wantErr)
			}
			// VerifySSHSIG must also reject invalid/small-order keys immediately.
			if vErr := VerifySSHSIG(pub, sshSigNamespaceGit, []byte(testCommitPayload), ""); !errors.Is(vErr, tc.wantErr) {
				t.Fatalf("VerifySSHSIG(%s) = %v, want %v", tc.name, vErr, tc.wantErr)
			}
		})
	}
}
