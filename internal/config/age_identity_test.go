package config

import (
	"bytes"
	"fmt"
	"io"
	"strings"
	"testing"

	"filippo.io/age/armor"

	"github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/agekey"
)

func TestEncryptedAgeIdentity(t *testing.T) {
	key, other := generateTestAgeKey(t), generateTestAgeKey(t)
	const passphrase = "test age passphrase"
	blob := agekey.ArmorWithPassphrase(t, key.identity, passphrase)
	raw, err := io.ReadAll(armor.NewReader(strings.NewReader(blob)))
	if err != nil {
		t.Fatal(err)
	}
	// Change the stanza before decryption. The work-factor check must reject it
	// before key derivation (and hence before the now-invalid header MAC).
	raw = bytes.Replace(raw, []byte(" 10\n"), fmt.Appendf(nil, " %d\n", maxIdentityWorkFactor+1), 1)
	var highCost bytes.Buffer
	w := armor.NewWriter(&highCost)
	if _, err := w.Write(raw); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, blob, password, wantErr string
	}{
		{"correct", blob, passphrase, ""},
		{"wrong passphrase", blob, "wrong", "decrypt armored identity"},
		{"unlisted key", agekey.ArmorWithPassphrase(t, other.identity, passphrase), passphrase, "does not match an allowed SOPS age recipient"},
		{"malformed armor", "-----BEGIN AGE ENCRYPTED FILE-----\nmalformed", passphrase, "decrypt armored identity"},
		{"excessive scrypt work", highCost.String(), passphrase, "work factor"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := encryptedAgeIdentityProvider{blob: tc.blob, recipients: []string{key.recipient}}
			ids, err := p.Identities(UnlockInput{Passphrase: secret.New(tc.password)})
			defer wipeIdentities(ids)
			if tc.wantErr == "" {
				if err != nil || len(ids) != 1 {
					t.Fatalf("got %d identities, error %v", len(ids), err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error = %v, want %q", err, tc.wantErr)
			}
		})
	}
}
