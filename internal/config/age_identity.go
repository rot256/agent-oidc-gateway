package config

import (
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"filippo.io/age"
	"filippo.io/age/armor"
	sopsconfig "github.com/getsops/sops/v3/config"
	sopsyaml "github.com/getsops/sops/v3/stores/yaml"
)

// ErrEmbeddedIdentityRecipient means the decrypted bootstrap identity does not
// match a recipient listed in the SOPS metadata and the configured allowlist.
var ErrEmbeddedIdentityRecipient = errors.New("armored identity does not match an allowed SOPS age recipient")

const ageIdentityField = "age-identity"
const maxIdentityWorkFactor = 18

func readEncryptedAgeIdentity(raw []byte) (string, error) {
	root, err := decodeSingleMappingYAML(raw, "age-identity")
	if err != nil {
		var styleErr *YAMLKeyStyleError
		if errors.Is(err, ErrYAMLReference) || errors.Is(err, ErrNonScalarYAMLKey) || errors.As(err, &styleErr) {
			return "", err
		}
		return "", errors.New("invalid encrypted configuration YAML")
	}
	n := findMappingValue(root, ageIdentityField)
	if n == nil {
		return "", nil
	}
	// The unlock page decrypts age-identity with the passphrase while the
	// config is still locked, so it must be readable then and be an armored
	// age file; anything else cannot be used for unlock.
	if !isArmoredAgeFile(n) {
		return "", errors.New("age-identity must contain an unencrypted armored age file")
	}
	return strings.TrimSpace(n.Value), nil
}

// addEncryptedIdentityProvider adds the optional bootstrap age-identity provider.
// Call this after establishing the SOPS recipient policy.
func addEncryptedIdentityProvider(raw []byte, opts *LoadOptions) error {
	blob, err := readEncryptedAgeIdentity(raw)
	if err != nil || blob == "" {
		return err
	}
	store := sopsyaml.NewStore(&sopsconfig.YAMLStoreConfig{})
	tree, err := store.LoadEncryptedFile(raw)
	if err != nil {
		return errors.New("cannot inspect SOPS recipients for age-identity")
	}
	var recipients []string
	for _, group := range tree.Metadata.KeyGroups {
		for _, key := range group {
			if key.TypeToIdentifier() == "age" && slices.Contains(opts.Policy.AllowedRecipients, key.ToString()) {
				recipients = append(recipients, key.ToString())
			}
		}
	}
	opts.Providers = append(slices.Clone(opts.Providers), encryptedAgeIdentityProvider{blob, recipients})
	return nil
}

type encryptedAgeIdentityProvider struct {
	blob       string
	recipients []string
}

func (encryptedAgeIdentityProvider) Name() string           { return ageIdentityField }
func (encryptedAgeIdentityProvider) NeedsInteractive() bool { return true }

func (p encryptedAgeIdentityProvider) Identities(in UnlockInput) ([]age.Identity, error) {
	if !in.HasPassphrase && in.Passphrase.IsEmpty() {
		return nil, ErrPassphraseRequired
	}
	id, err := age.NewScryptIdentity(in.Passphrase.Reveal())
	if err != nil {
		return nil, err
	}
	id.SetMaxWorkFactor(maxIdentityWorkFactor)
	reader, err := age.Decrypt(armor.NewReader(strings.NewReader(p.blob)), id)
	if err != nil {
		return nil, fmt.Errorf("decrypt armored identity: %w", err)
	}
	const maxIdentityBytes = 4096
	plain, err := io.ReadAll(io.LimitReader(reader, maxIdentityBytes+1))
	defer clear(plain)
	if err != nil || len(plain) > maxIdentityBytes {
		return nil, errors.New("invalid armored identity payload")
	}
	ids, err := parseAgeIdentities(string(plain))
	if err != nil || len(ids) != 1 {
		wipeIdentities(ids)
		return nil, errors.New("armored identity must contain exactly one age identity (hybrid or X25519)")
	}
	if !slices.Contains(p.recipients, identityRecipient(ids[0])) {
		wipeIdentities(ids)
		return nil, ErrEmbeddedIdentityRecipient
	}
	return ids, nil
}

func parseNativeIdentity(key string) (age.Identity, error) {
	if strings.HasPrefix(key, "AGE-SECRET-KEY-PQ-1") {
		return age.ParseHybridIdentity(key)
	}
	return age.ParseX25519Identity(key)
}

func identityRecipient(id age.Identity) string {
	switch id := id.(type) {
	case *age.X25519Identity:
		return id.Recipient().String()
	case *age.HybridIdentity:
		return id.Recipient().String()
	default:
		return ""
	}
}
