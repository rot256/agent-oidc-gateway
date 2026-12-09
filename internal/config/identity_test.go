package config

import (
	"strings"
	"testing"
)

// The signer-syntax rules for github.identity apply only when commit signing
// is configured; without a signing key a previously valid identity still loads.
func TestCommitIdentitySyntaxOnlyWithSigningKey(t *testing.T) {
	ghKey, _ := testSSHPrivateKeyPEM(t)
	signKey, _ := testSSHPrivateKeyPEM(t)
	withSigning := string(sampleConfigYAML(t, ghKey, signKey))
	start, end := strings.Index(withSigning, "signing:\n"), strings.Index(withSigning, "boxes:\n")
	if start < 0 || end <= start {
		t.Fatal("unexpected sampleConfigYAML layout")
	}
	noSigning := withSigning[:start] + withSigning[end:]

	recipient := generateTestAgeKey(t)
	opts := LoadOptions{
		Policy:        LoadPolicy{AllowedKeyTypes: []string{"age"}, AllowedRecipients: []string{recipient.recipient}},
		AgeIdentities: []string{recipient.identity},
	}
	_, retained, err := DecryptForReload(encryptSOPSFixture(t, []byte(withSigning), [][]string{{recipient.recipient}}, 0), opts)
	if err != nil {
		t.Fatalf("DecryptForReload: %v", err)
	}
	defer retained.Close()

	setIdentity := func(yaml, field, value string) string {
		old := map[string]string{"name": "name: Alice Example", "email": "email: alice@example.com"}[field]
		if !strings.Contains(yaml, old) {
			t.Fatalf("fixture lacks %q", old)
		}
		return strings.Replace(yaml, old, field+": "+value, 1)
	}

	for _, tc := range []struct {
		field, value, want string
	}{
		{"name", `"Alice Example "`, "github.identity.name is invalid with commit signing configured"},
		{"name", `"Alice <Example>"`, "github.identity.name is invalid with commit signing configured"},
		{"email", `"alice @example.com"`, "github.identity.email is invalid with commit signing configured"},
		{"email", `"alice@example.com>"`, "github.identity.email is invalid with commit signing configured"},
	} {
		t.Run(tc.field+"="+tc.value, func(t *testing.T) {
			// Signing configured: rejected with the field named, at load and on reload.
			bad := setIdentity(withSigning, tc.field, tc.value)
			_, err := ParseStrict([]byte(bad))
			if err == nil || !strings.Contains(err.Error(), "github.identity."+tc.field) {
				t.Fatalf("ParseStrict error = %v, want field %q", err, tc.field)
			}
			_, _, err = retained.Reload(encryptSOPSFixture(t, []byte(bad), [][]string{{recipient.recipient}}, 0), opts)
			if err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), "invalid github configuration") {
				t.Fatalf("Reload error = %v, want %q", err, tc.want)
			}
			for _, secret := range []string{"Alice", "alice@", "@example"} {
				if strings.Contains(err.Error(), secret) {
					t.Fatalf("Reload error echoes the configured value: %v", err)
				}
			}

			// Signing disabled: the identity is never used, so the old non-blank check applies.
			ok := setIdentity(noSigning, tc.field, tc.value)
			cfg, err := ParseStrict([]byte(ok))
			if err != nil {
				t.Fatalf("ParseStrict without signing key rejected a previously valid identity: %v", err)
			}
			if !cfg.Signing.Key.IsEmpty() {
				t.Fatal("fixture still has a signing key")
			}
			enc := encryptSOPSFixture(t, []byte(ok), [][]string{{recipient.recipient}}, 0)
			if _, _, err := retained.Reload(enc, opts); err != nil {
				t.Fatalf("Reload without signing key rejected a previously valid identity: %v", err)
			}
		})
	}

	// Blank fields stay required in every configuration.
	for _, yaml := range []string{withSigning, noSigning} {
		for _, field := range []string{"name", "email"} {
			_, err := ParseStrict([]byte(setIdentity(yaml, field, `"  "`)))
			if err == nil || !strings.Contains(err.Error(), "github.identity."+field+" is required") {
				t.Errorf("blank %s: error = %v", field, err)
			}
		}
	}
}
