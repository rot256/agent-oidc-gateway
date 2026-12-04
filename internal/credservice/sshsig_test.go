package credservice

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestSignSSHSIG_MatchesSSHKeygenByteForByte(t *testing.T) {
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Fatalf("ssh-keygen binary is required: %v", err)
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	privBlock, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	privPEM := pem.EncodeToMemory(privBlock)
	signer, err := ssh.ParsePrivateKey(privPEM)
	if err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	pubAuth := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))

	dir := t.TempDir()
	keyFile := filepath.Join(dir, "id_ed25519")
	if err := os.WriteFile(keyFile, privPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	allowedSigners := filepath.Join(dir, "allowed_signers")
	if err := os.WriteFile(allowedSigners, []byte("alice@example.com "+pubAuth+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name    string
		payload []byte
	}{
		{"empty", []byte{}},
		{"commit_object", []byte("tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\nauthor Alice Example <alice@example.com> 1700000000 +0000\ncommitter Alice Example <alice@example.com> 1700000000 +0000\n\ntest commit\n")},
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
			cmdSign := exec.Command("ssh-keygen", "-Y", "sign", "-n", "git", "-f", keyFile, payloadPath)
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

			// Verify our signature with real ssh-keygen -Y verify -n git.
			sigPath := filepath.Join(dir, tc.name+".gw.sig")
			if err := os.WriteFile(sigPath, []byte(got), 0o600); err != nil {
				t.Fatal(err)
			}
			cmdVerify := exec.Command("ssh-keygen", "-Y", "verify", "-f", allowedSigners, "-I", "alice@example.com", "-n", "git", "-s", sigPath)
			cmdVerify.Stdin = bytes.NewReader(tc.payload)
			if out, err := cmdVerify.CombinedOutput(); err != nil {
				t.Fatalf("ssh-keygen -Y verify rejected signature: %v\n%s", err, string(out))
			}
		})
	}
}
