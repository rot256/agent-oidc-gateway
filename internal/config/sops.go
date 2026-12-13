package config

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"filippo.io/age"
	sopsaes "github.com/getsops/sops/v3/aes"
	sopsage "github.com/getsops/sops/v3/age"
	sopsconfig "github.com/getsops/sops/v3/config"
	"github.com/getsops/sops/v3/keyservice"
	sopslogging "github.com/getsops/sops/v3/logging"
	sopsyaml "github.com/getsops/sops/v3/stores/yaml"
	"github.com/rot256/age-plugin-sym/sym"
	"github.com/sirupsen/logrus"
	"go.yaml.in/yaml/v3"

	"github.com/rot256/agent-oidc-gateway/internal/agentpki"
	"github.com/rot256/agent-oidc-gateway/internal/config/cfgval"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
)

// ErrPassphraseRequired indicates that one or more configured identity providers
// require interactive unlock input (a passphrase or a pasted age secret key)
// before the config can be decrypted.
var ErrPassphraseRequired = errors.New("unlock key required to open age identity")

var (
	// ErrReloadMetadata indicates SOPS metadata, key policy, or unlock metadata
	// failed validation during config reload.
	ErrReloadMetadata = errors.New("SOPS metadata failed YAML or key policy validation")
	// ErrReloadDecrypt indicates SOPS decryption or key loading failed during
	// config reload.
	ErrReloadDecrypt = errors.New("SOPS decryption or integrity verification failed")
	// ErrReloadValidation indicates decrypted configuration validation or strict
	// YAML decoding failed during config reload.
	ErrReloadValidation = errors.New("configuration validation failed")
)

func init() {
	SilenceSOPSLogging()
}

// SilenceSOPSLogging disables all SOPS logrus loggers and the global logrus
// logger so library warnings never emit unredacted YAML comments or metadata.
func SilenceSOPSLogging() {
	sopslogging.SetLevel(logrus.PanicLevel)
	for _, logger := range sopslogging.Loggers {
		logger.SetLevel(logrus.PanicLevel)
		logger.Out = io.Discard
	}
	logrus.SetLevel(logrus.PanicLevel)
	logrus.SetOutput(io.Discard)
}

var (
	// ErrBootstrapCACertMissing is returned when locked startup cannot find
	// a cleartext agent_identity.ca_cert value.
	ErrBootstrapCACertMissing = errors.New("bootstrap yaml: agent_identity.ca_cert is missing")
	// ErrBootstrapCACertEncrypted is returned when agent_identity.ca_cert is
	// still SOPS-encrypted during locked startup.
	ErrBootstrapCACertEncrypted = errors.New("bootstrap yaml: agent_identity.ca_cert is encrypted")
	// ErrBootstrapCACertInvalid is returned when cleartext agent_identity.ca_cert
	// is not a valid ML-DSA-65 client CA certificate.
	ErrBootstrapCACertInvalid = errors.New("bootstrap yaml: agent_identity.ca_cert is invalid")
)

// sopsEnvMu serializes in-process environment sanitization around sops/v3/decrypt.
var sopsEnvMu sync.Mutex

// UnlockInput carries one-time interactive credentials entered on the unlock
// form (§12a). Callers must discard it immediately after decryption.
// HasPassphrase distinguishes an explicitly submitted empty passphrase ("")
// from no passphrase submission at all.
type UnlockInput struct {
	HasPassphrase bool
	Passphrase    secret.String
	AgeSecretKey  secret.String
}

// IdentityProvider supplies one or more parsed age.Identity values for SOPS
// decryption (§12a). Returning age.Identity directly lets in-process plugin
// identities (such as age-plugin-sym) run without spawning a plugin binary or
// touching SOPS_AGE_KEY in the process environment. The caller takes
// ownership of the returned identities.
type IdentityProvider interface {
	Name() string
	NeedsInteractive() bool
	Identities(in UnlockInput) ([]age.Identity, error)
}

// FileIdentityProvider reads a plain age identity file (e.g. a TPM-sealed
// credential file from $CREDENTIALS_DIRECTORY or a container volume key file).
type FileIdentityProvider struct {
	Path string
}

func (p FileIdentityProvider) Name() string           { return "file:" + p.Path }
func (p FileIdentityProvider) NeedsInteractive() bool { return false }

func (p FileIdentityProvider) Identities(_ UnlockInput) ([]age.Identity, error) {
	data, err := os.ReadFile(p.Path)
	if err != nil {
		return nil, fmt.Errorf("read age identity file %q: %w", p.Path, err)
	}
	defer clear(data)
	return parseAgeIdentities(string(data))
}

// RawIdentityProvider supplies an in-memory age identity (primarily for tests).
type RawIdentityProvider struct {
	Identity string
}

func (p RawIdentityProvider) Name() string           { return "raw" }
func (p RawIdentityProvider) NeedsInteractive() bool { return false }

func (p RawIdentityProvider) Identities(_ UnlockInput) ([]age.Identity, error) {
	return parseAgeIdentities(p.Identity)
}

// symWipeIdentity pairs a *sym.Identity with its underlying *sym.Passphrase so
// the buffer can be wiped when the gateway no longer needs it (§12a).
type symWipeIdentity struct {
	*sym.Identity
	pass *sym.Passphrase
}

func (w symWipeIdentity) Wipe() {
	w.pass.Wipe()
}

// PassphraseIdentityProvider turns the UI unlock passphrase into an in-process
// age-plugin-sym identity (github.com/rot256/age-plugin-sym/sym.NewIdentity),
// so the age-plugin-sym binary is never spawned as a subprocess (§12a).
type PassphraseIdentityProvider struct{}

func (p PassphraseIdentityProvider) Name() string           { return "passphrase-sym" }
func (p PassphraseIdentityProvider) NeedsInteractive() bool { return true }

func (p PassphraseIdentityProvider) Identities(in UnlockInput) ([]age.Identity, error) {
	if !in.HasPassphrase && in.Passphrase.IsEmpty() {
		return nil, ErrPassphraseRequired
	}
	// Pass the bytes verbatim with no trimming or newline stripping; NewPassphrase
	// retains raw directly so Wipe() clears this copy.
	pass := sym.NewPassphrase([]byte(in.Passphrase.Reveal()))
	return []age.Identity{symWipeIdentity{
		Identity: sym.NewIdentity(pass),
		pass:     pass,
	}}, nil
}

// UIKeyIdentityProvider accepts a pasted hybrid or classic age secret key
// entered on the unlock page, provided its public recipient is in
// AllowedRecipients (§12a).
type UIKeyIdentityProvider struct {
	AllowedRecipients []string
}

func (p UIKeyIdentityProvider) Name() string           { return "ui-age-key" }
func (p UIKeyIdentityProvider) NeedsInteractive() bool { return true }

func (p UIKeyIdentityProvider) Identities(in UnlockInput) ([]age.Identity, error) {
	key := strings.TrimSpace(in.AgeSecretKey.Reveal())
	if key == "" {
		return nil, ErrPassphraseRequired
	}
	parsed, err := parseNativeIdentity(key)
	if err != nil {
		return nil, errors.New("invalid age secret key")
	}
	pub := identityRecipient(parsed)
	if len(p.AllowedRecipients) > 0 && !slices.Contains(p.AllowedRecipients, pub) {
		wipeIdentities([]age.Identity{parsed})
		return nil, fmt.Errorf("pasted age key recipient %q is not configured as UI-supplied", pub)
	}
	return []age.Identity{parsed}, nil
}

// LoadPolicy constrains which SOPS key backends, recipients, and optional
// key-group minimums are permitted before decrypting (§12a).
type LoadPolicy struct {
	// AllowedKeyTypes lists permitted SOPS master key identifiers (e.g. "age").
	AllowedKeyTypes []string
	// AllowedRecipients lists permitted master key recipient strings (e.g. age1...).
	AllowedRecipients []string
	// MinKeyGroups optionally requires at least this many key groups (0 = no extra minimum).
	MinKeyGroups int
	// MinShamirThreshold optionally requires effective shamir_threshold >= this value (0 = no extra minimum).
	MinShamirThreshold int
}

// LoadOptions controls SOPS decryption and metadata verification.
type LoadOptions struct {
	// AutoSymRecipient enables the gateway's passphrase provider when the
	// document declares an age-plugin-sym recipient.
	AutoSymRecipient bool
	Policy           LoadPolicy
	// Providers is the pluggable list of SOPS identity providers (plain files,
	// passphrase-protected age files, UI-supplied age keys).
	Providers []IdentityProvider
	// Passphrase is a convenience shorthand for Unlock.Passphrase.
	Passphrase string
	// Unlock carries interactive unlock credentials (passphrase and/or pasted age key).
	Unlock UnlockInput
	// AgeIdentities and AgeIdentityFiles are convenience shortcuts appended as
	// RawIdentityProvider and FileIdentityProvider respectively.
	AgeIdentities    []string
	AgeIdentityFiles []string
}

func (o LoadOptions) effectiveUnlock() UnlockInput {
	u := o.Unlock
	if !u.HasPassphrase && u.Passphrase.IsEmpty() && o.Passphrase != "" {
		u.Passphrase = secret.New(o.Passphrase)
		u.HasPassphrase = true
	}
	if !u.Passphrase.IsEmpty() {
		u.HasPassphrase = true
	}
	return u
}

func (o LoadOptions) allProviders() []IdentityProvider {
	out := make([]IdentityProvider, 0, len(o.Providers)+len(o.AgeIdentities)+len(o.AgeIdentityFiles))
	for _, p := range o.Providers {
		if p != nil {
			out = append(out, p)
		}
	}
	for _, raw := range o.AgeIdentities {
		out = append(out, RawIdentityProvider{Identity: raw})
	}
	for _, path := range o.AgeIdentityFiles {
		out = append(out, FileIdentityProvider{Path: path})
	}
	return out
}

// HasInteractiveProvider reports whether opts includes any key provider that
// can be entered in the owner UI (passphrase or pasted age key). When false,
// the gateway has no locked state and no /unlock page.
func (o LoadOptions) HasInteractiveProvider() bool {
	for _, p := range o.allProviders() {
		if p.NeedsInteractive() {
			return true
		}
	}
	return false
}

// KeyGroupStatus reports whether a SOPS key group is already satisfied by the
// loaded non-interactive identity providers (§12a).
type KeyGroupStatus struct {
	Index      int
	Satisfied  bool
	KeyCount   int
	Recipients []string
}

// UnlockPlan summarizes which SOPS key groups are already satisfied and which
// interactive inputs the unlock page should offer (§10b, §12a).
type UnlockPlan struct {
	Threshold         int
	Groups            []KeyGroupStatus
	AcceptsPassphrase bool
	AcceptsAgeKey     bool
}

// InspectUnlockPlan inspects the encrypted YAML's SOPS key groups and compares
// them against the non-interactive providers in opts without decrypting.
func InspectUnlockPlan(encryptedYAML []byte, opts LoadOptions) (*UnlockPlan, error) {
	store := sopsyaml.NewStore(&sopsconfig.YAMLStoreConfig{})
	tree, err := store.LoadEncryptedFile(encryptedYAML)
	if err != nil {
		return nil, fmt.Errorf("inspect sops key groups: %w", err)
	}

	loadedRecipients := make(map[string]struct{})
	plan := &UnlockPlan{
		Threshold: effectiveShamirThreshold(tree.Metadata.ShamirThreshold, len(tree.Metadata.KeyGroups)),
	}

	for _, p := range opts.allProviders() {
		switch p.(type) {
		case PassphraseIdentityProvider, *PassphraseIdentityProvider, encryptedAgeIdentityProvider:
			plan.AcceptsPassphrase = true
			continue
		case UIKeyIdentityProvider, *UIKeyIdentityProvider:
			plan.AcceptsAgeKey = true
			continue
		}
		if p.NeedsInteractive() {
			continue
		}
		ids, err := p.Identities(UnlockInput{})
		if err != nil {
			continue
		}
		for _, id := range ids {
			if recipient := identityRecipient(id); recipient != "" {
				loadedRecipients[recipient] = struct{}{}
			}
		}
		wipeIdentities(ids)
	}

	for idx, group := range tree.Metadata.KeyGroups {
		gs := KeyGroupStatus{
			Index:    idx + 1,
			KeyCount: len(group),
		}
		for _, mk := range group {
			rec := mk.ToString()
			gs.Recipients = append(gs.Recipients, rec)
			if _, ok := loadedRecipients[rec]; ok {
				gs.Satisfied = true
			}
		}
		plan.Groups = append(plan.Groups, gs)
	}
	return plan, nil
}

// Known non-backend fields under the top-level `sops:` YAML mapping.
var knownSOPSMetadataFields = map[string]struct{}{
	"mac":                       {},
	"lastmodified":              {},
	"version":                   {},
	"shamir_threshold":          {},
	"encrypted_regex":           {},
	"unencrypted_regex":         {},
	"encrypted_suffix":          {},
	"unencrypted_suffix":        {},
	"encrypted_comment_regex":   {},
	"unencrypted_comment_regex": {},
	"mac_only_encrypted":        {},
	"key_groups":                {},
}

// StartupLoadOptions adds the interactive providers declared by the candidate.
func StartupLoadOptions(encryptedYAML []byte, opts LoadOptions) (LoadOptions, error) {
	if opts.AutoSymRecipient {
		hasSym, err := HasSymRecipient(encryptedYAML)
		if err != nil {
			return LoadOptions{}, err
		}
		if hasSym {
			opts.Providers = append(slices.Clone(opts.Providers), PassphraseIdentityProvider{})
		}
	}
	if err := addEncryptedIdentityProvider(encryptedYAML, &opts); err != nil {
		return LoadOptions{}, err
	}
	return opts, nil
}

// loadNonInteractiveIdentities applies the same provider failure rule for
// startup and reload. A failed file provider may be skipped only if the
// candidate can offer interactive unlock.
func loadNonInteractiveIdentities(opts LoadOptions) (ids []age.Identity, skipped bool, err error) {
	allowFallback := opts.HasInteractiveProvider()
	for _, p := range opts.allProviders() {
		if p.NeedsInteractive() {
			continue
		}
		fresh, err := p.Identities(UnlockInput{})
		if err != nil {
			if allowFallback {
				skipped = true
				continue
			}
			wipeIdentities(ids)
			return nil, false, fmt.Errorf("identity provider %s: %w", p.Name(), err)
		}
		ids = append(ids, fresh...)
	}
	return ids, skipped, nil
}

// DecryptAndLoad verifies the encrypted YAML's SOPS metadata, collects identities
// from configured providers, sanitizes SOPS_* environment variables, decrypts in
// memory via the SOPS Go library, and strictly parses the decrypted YAML.
//
// When an interactive provider is configured, a missing or unreadable
// non-interactive identity file contributes zero identities so the gateway can
// start locked and fall back to passphrase/UI unlock (§12a).
func DecryptAndLoad(encryptedYAML []byte, opts LoadOptions) (*Config, error) {
	if err := ValidateSOPSMetadata(encryptedYAML, opts.Policy); err != nil {
		return nil, cfgval.Check("SOPS metadata failed YAML or key policy validation", err)
	}
	opts, err := StartupLoadOptions(encryptedYAML, opts)
	if err != nil {
		return nil, cfgval.Check("invalid age identity or SOPS unlock metadata", err)
	}
	cfg, ids, err := decryptForReloadValidated(encryptedYAML, opts)
	ids.Close()
	return cfg, err
}

// ReloadIdentities owns the interactive identities supplied during unlock.
// Non-interactive providers are consulted again on each reload.
type ReloadIdentities struct {
	identities []age.Identity
}

func (r *ReloadIdentities) Close() {
	wipeIdentities(r.identities)
	r.identities = nil
}

func wipeIdentities(ids []age.Identity) {
	for _, id := range ids {
		switch id := id.(type) {
		case interface{ Wipe() }:
			id.Wipe()
		case *age.X25519Identity:
			// age does not expose a zeroization API. Drop its private key reference.
			*id = age.X25519Identity{}
		case *age.HybridIdentity:
			*id = age.HybridIdentity{}
		}
	}
	clear(ids)
}

// DecryptForReload loads the config and transfers ownership of interactive
// identities to the caller on success.
func DecryptForReload(encryptedYAML []byte, opts LoadOptions) (cfg *Config, retained ReloadIdentities, err error) {
	if err := ValidateSOPSMetadata(encryptedYAML, opts.Policy); err != nil {
		return nil, retained, cfgval.Check("SOPS metadata failed YAML or key policy validation", err)
	}
	return decryptForReloadValidated(encryptedYAML, opts)
}

func decryptForReloadValidated(encryptedYAML []byte, opts LoadOptions) (cfg *Config, retained ReloadIdentities, err error) {

	unlock := opts.effectiveUnlock()
	hasInteractiveInput := unlock.HasPassphrase || strings.TrimSpace(unlock.AgeSecretKey.Reveal()) != ""
	identities, _, err := loadNonInteractiveIdentities(opts)
	if err != nil {
		return nil, retained, cfgval.Check("SOPS decryption failed: a configured identity provider could not load its key", err)
	}
	var deferredInteractive bool
	var interactiveErrs []error
	defer func() {
		wipeIdentities(identities)
		if err != nil {
			retained.Close()
		}
	}()

	for _, p := range opts.allProviders() {
		if !p.NeedsInteractive() {
			continue
		}
		if !hasInteractiveInput {
			deferredInteractive = true
			continue
		}
		ids, err := p.Identities(unlock)
		if err != nil {
			if !errors.Is(err, ErrPassphraseRequired) {
				interactiveErrs = append(interactiveErrs, fmt.Errorf("identity provider %s: %w", p.Name(), err))
			}
			continue
		}
		retained.identities = append(retained.identities, ids...)
	}

	if len(interactiveErrs) > 0 && len(retained.identities) == 0 && len(identities) == 0 {
		return nil, retained, cfgval.Check("SOPS interactive unlock failed", errors.Join(interactiveErrs...))
	}
	plaintext, err := decryptForStartup(encryptedYAML, append(slices.Clone(retained.identities), identities...), deferredInteractive)
	if err != nil {
		if errors.Is(err, ErrPassphraseRequired) {
			if len(interactiveErrs) > 0 {
				err = fmt.Errorf("%w; %v", errors.Join(interactiveErrs...), err)
			}
			return nil, retained, cfgval.Check("SOPS config requires interactive unlock", err)
		}
		if len(interactiveErrs) > 0 {
			err = fmt.Errorf("%w; %v", errors.Join(interactiveErrs...), err)
		}
		return nil, retained, cfgval.Check("SOPS decryption or integrity verification failed", err)
	}
	defer clear(plaintext)

	cfg, err = ParseStrict(plaintext)
	if err != nil {
		return nil, retained, cfgval.Check("strict YAML decoding failed", err)
	}
	return cfg, retained, nil
}

// decryptForStartup decides whether startup can decrypt or must offer unlock.
func decryptForStartup(encryptedYAML []byte, identities []age.Identity, deferredInteractive bool) ([]byte, error) {
	if len(identities) == 0 && deferredInteractive {
		return nil, ErrPassphraseRequired
	}
	plaintext, err := decryptInMemory(encryptedYAML, identities)
	if err != nil {
		if deferredInteractive {
			return nil, fmt.Errorf("%w: %v", ErrPassphraseRequired, err)
		}
		return nil, fmt.Errorf("sops decrypt: %w", err)
	}
	return plaintext, nil
}

// Reload checks policy and parses a replacement config using the retained
// interactive identities and fresh non-interactive identities. Its errors are
// safe to show in the UI and audit log, even when YAML errors quote input.
func (r *ReloadIdentities) Reload(encryptedYAML []byte, opts LoadOptions) (*Config, bool, error) {
	if err := ValidateSOPSMetadata(encryptedYAML, opts.Policy); err != nil {
		if errors.Is(err, ErrYAMLReference) || errors.Is(err, ErrNonScalarYAMLKey) {
			return nil, false, cfgval.Check(err.Error(), fmt.Errorf("%w: %w", ErrReloadMetadata, err))
		}
		return nil, false, cfgval.Check(cfgval.Diagnostic(err, "SOPS metadata failed YAML or key policy validation").Error(), ErrReloadMetadata)
	}
	opts, err := StartupLoadOptions(encryptedYAML, opts)
	if err != nil {
		return nil, false, cfgval.Check(cfgval.Diagnostic(err, "invalid age identity or SOPS unlock metadata").Error(), ErrReloadMetadata)
	}
	fresh, providerFailed, err := loadNonInteractiveIdentities(opts)
	if err != nil {
		return nil, false, cfgval.Check("a configured identity provider could not load its key", ErrReloadDecrypt)
	}
	defer wipeIdentities(fresh)

	// Predict restart without retained keys before trying interactive decryption.
	plaintext, err := decryptForStartup(encryptedYAML, fresh, opts.HasInteractiveProvider())
	unattended := err == nil
	if errors.Is(err, ErrPassphraseRequired) && len(r.identities) > 0 {
		plaintext, err = decryptInMemory(encryptedYAML, append(slices.Clone(r.identities), fresh...))
	}
	if err != nil {
		if providerFailed {
			return nil, false, cfgval.Check("an identity provider could not load its key", ErrReloadDecrypt)
		}
		if errors.Is(err, ErrPassphraseRequired) {
			return nil, false, cfgval.Check("SOPS config requires interactive unlock and no unlock identity is available for reload", ErrPassphraseRequired)
		}
		return nil, false, ErrReloadDecrypt
	}
	defer clear(plaintext)
	cfg, err := ParseStrict(plaintext)
	if err != nil {
		return nil, false, cfgval.Check(cfgval.Diagnostic(err, "strict YAML decoding failed").Error(), ErrReloadValidation)
	}
	return cfg, unattended, nil
}

// BootstrapStatusPage holds the unencrypted fields needed to bind both the
// UI listener and the agent HTTPS listener and to authenticate UI login while
// the SOPS config is still locked (§5.6, §5.7, §10b, §12a).
type BootstrapStatusPage struct {
	Instance            string
	ListenAddr          string
	ListenCert          string
	ListenKey           secret.String
	Addr                string
	Cert                string
	Key                 secret.String
	BaseURL             string
	UIClientID          string
	Issuer              string
	ClientSecret        secret.String
	GroupsClaim         string
	GroupsScope         string
	UsernameClaim       string
	UsernameClaimUnique bool
	UnlockPrincipals    []string
	// Session is the effective owner UI sign-in session lifetime from
	// cleartext status_page.session, defaults when unset.
	Session UISessionLifetime
}

// EffectiveBaseURL returns the canonical https:// origin used for owner approve,
// Origin checks, and OIDC callback URLs, defaulting to https://<addr> when
// base_url is omitted.
func (b BootstrapStatusPage) EffectiveBaseURL() string {
	if s := strings.TrimSpace(b.BaseURL); s != "" {
		return strings.TrimRight(s, "/")
	}
	return "https://" + strings.TrimSpace(b.Addr)
}

// ParseBootstrapStatusPage extracts the unencrypted listener and public Pocket
// ID UI-login fields from a SOPS-encrypted YAML file without decrypting it.
// Any encrypted ("ENC[...]") value at these paths is rejected.
func ParseBootstrapStatusPage(encryptedYAML []byte) (BootstrapStatusPage, error) {
	root, err := decodeSingleMappingYAML(encryptedYAML, "bootstrap yaml")
	if err != nil {
		return BootstrapStatusPage{}, err
	}
	spNode := findMappingValue(root, "status_page")
	if spNode == nil || spNode.Kind != yaml.MappingNode {
		err := errors.New("bootstrap yaml: missing status_page mapping")
		return BootstrapStatusPage{}, cfgval.Check(err.Error(), err)
	}
	getPlainFrom := func(mapping *yaml.Node, prefix, key string, required bool) (string, error) {
		if mapping == nil {
			if !required {
				return "", nil
			}
			err := fmt.Errorf("bootstrap yaml: %s%s is required", prefix, key)
			return "", cfgval.Check(err.Error(), err)
		}
		n := findMappingValue(mapping, key)
		if n == nil || n.Kind != yaml.ScalarNode {
			if !required {
				return "", nil
			}
			err := fmt.Errorf("bootstrap yaml: %s%s is required", prefix, key)
			return "", cfgval.Check(err.Error(), err)
		}
		v := strings.TrimSpace(n.Value)
		if v == "" {
			if !required {
				return "", nil
			}
			err := fmt.Errorf("bootstrap yaml: %s%s is required", prefix, key)
			return "", cfgval.Check(err.Error(), err)
		}
		if isSOPSEncryptedScalar(n) {
			err := fmt.Errorf("bootstrap yaml: %s%s must be unencrypted", prefix, key)
			return "", cfgval.Check(err.Error(), err)
		}
		return v, nil
	}

	instance, _ := getPlainFrom(root, "", "instance", false)

	var listenAddr, listenCert, listenKey string
	if listenNode := findMappingValue(root, "listen"); listenNode != nil && listenNode.Kind == yaml.MappingNode {
		var err error
		if listenAddr, err = getPlainFrom(listenNode, "listen.", "addr", false); err != nil {
			return BootstrapStatusPage{}, err
		}
		if listenAddr != "" {
			if err := cfgval.ValidateHostPort("listen.addr", listenAddr); err != nil {
				return BootstrapStatusPage{}, cfgval.Check("bootstrap yaml: listen.addr must be host:port", err)
			}
		}
		if listenCert, err = getPlainFrom(listenNode, "listen.", "cert", false); err != nil {
			return BootstrapStatusPage{}, err
		}
		// listen.key may be an encrypted inline PEM private key in SOPS (§3);
		// leave it empty during bootstrap so unattended startup can load the
		// decrypted inline key after SOPS decryption.
		if keyNode := findMappingValue(listenNode, "key"); keyNode != nil && keyNode.Kind == yaml.ScalarNode {
			v := strings.TrimSpace(keyNode.Value)
			if v != "" && !isSOPSEncryptedScalar(keyNode) {
				listenKey = v
			}
		}
	}

	addr, err := getPlainFrom(spNode, "status_page.", "addr", true)
	if err != nil {
		return BootstrapStatusPage{}, err
	}
	if err := cfgval.ValidateHostPort("status_page.addr", addr); err != nil {
		return BootstrapStatusPage{}, cfgval.Check("bootstrap yaml: status_page.addr must be host:port", err)
	}
	certPath, err := getPlainFrom(spNode, "status_page.", "cert", true)
	if err != nil {
		return BootstrapStatusPage{}, err
	}
	keyPath, err := getPlainFrom(spNode, "status_page.", "key", true)
	if err != nil {
		return BootstrapStatusPage{}, err
	}
	baseURL, err := getPlainFrom(spNode, "status_page.", "base_url", false)
	if err != nil {
		return BootstrapStatusPage{}, err
	}
	if baseURL != "" {
		if err := cfgval.ValidateHTTPSOrigin("status_page.base_url", baseURL); err != nil {
			return BootstrapStatusPage{}, cfgval.Check("invalid status_page.base_url configuration", err)
		}
	}
	uiClientID, err := getPlainFrom(spNode, "status_page.", "ui_client_id", false)
	if err != nil {
		return BootstrapStatusPage{}, err
	}
	session, err := parseBootstrapUISession(findMappingValue(spNode, "session"))
	if err != nil {
		return BootstrapStatusPage{}, err
	}
	var issuer, idpClientID, groupsClaim, groupsScope, usernameClaim string
	var usernameClaimUnique bool
	if idpNode := findMappingValue(root, "idp"); idpNode != nil && idpNode.Kind == yaml.MappingNode {
		issuer, _ = getPlainFrom(idpNode, "idp.", "issuer", false)
		idpClientID, _ = getPlainFrom(idpNode, "idp.", "client_id", false)
		// idp.client_secret is never read from cleartext bootstrap YAML; when
		// configured for unattended startup it stays encrypted and is populated
		// after SOPS decryption.
		groupsClaim, _ = getPlainFrom(idpNode, "idp.", "groups_claim", false)
		groupsScope, _ = getPlainFrom(idpNode, "idp.", "groups_scope", false)
		usernameClaim, _ = getPlainFrom(idpNode, "idp.", "username_claim", false)
		if uNode := findMappingValue(idpNode, "username_claim_unique"); uNode != nil && uNode.Kind == yaml.ScalarNode {
			usernameClaimUnique = strings.EqualFold(strings.TrimSpace(uNode.Value), "true")
		}
	}
	if uiClientID == "" {
		if idpClientID != "" {
			uiClientID = idpClientID
		} else if instance != "" {
			uiClientID = "gateway-" + instance + "-ui"
		}
	}

	var unlockPrincipals []string
	if unlockNode := findMappingValue(root, "unlock"); unlockNode != nil {
		if unlockNode.Kind != yaml.SequenceNode {
			err := errors.New("bootstrap yaml: unlock must be a list of principals (user:<name> or idp:<group>)")
			return BootstrapStatusPage{}, cfgval.Check(err.Error(), err)
		}
		for _, item := range unlockNode.Content {
			if isSOPSEncryptedScalar(item) {
				err := errors.New("bootstrap yaml: unlock must be unencrypted")
				return BootstrapStatusPage{}, cfgval.Check(err.Error(), err)
			}
			v := strings.TrimSpace(item.Value)
			if err := ValidatePrincipal(v); err != nil {
				return BootstrapStatusPage{}, cfgval.Check("bootstrap yaml: unlock contains an invalid principal", fmt.Errorf("bootstrap yaml: unlock: %w", err))
			}
			unlockPrincipals = append(unlockPrincipals, v)
		}
	}

	return BootstrapStatusPage{
		Instance:            instance,
		ListenAddr:          listenAddr,
		ListenCert:          listenCert,
		ListenKey:           secret.New(listenKey),
		Addr:                addr,
		Cert:                certPath,
		Key:                 secret.New(keyPath),
		BaseURL:             baseURL,
		UIClientID:          uiClientID,
		Issuer:              issuer,
		GroupsClaim:         groupsClaim,
		GroupsScope:         groupsScope,
		UsernameClaim:       usernameClaim,
		UsernameClaimUnique: usernameClaimUnique,
		UnlockPrincipals:    unlockPrincipals,
		Session:             session,
	}, nil
}

// ErrBootstrapSessionEncrypted reports a SOPS-encrypted value under
// status_page.session: locked startup must read the session lifetime.
var ErrBootstrapSessionEncrypted = errors.New("bootstrap yaml: status_page.session must be unencrypted")

// parseBootstrapUISession decodes the cleartext status_page.session node
// (nil or null when unset) with the same rules as the decrypted config.
func parseBootstrapUISession(node *yaml.Node) (UISessionLifetime, error) {
	var s UISessionConfig
	if node == nil || node.Tag == "!!null" {
		return s.Effective(), nil
	}
	if isSOPSEncryptedScalar(node) {
		return UISessionLifetime{}, cfgval.Check(ErrBootstrapSessionEncrypted.Error(), ErrBootstrapSessionEncrypted)
	}
	if node.Kind == yaml.MappingNode {
		for i := 1; i < len(node.Content); i += 2 {
			if isSOPSEncryptedScalar(node.Content[i]) {
				return UISessionLifetime{}, cfgval.Check(ErrBootstrapSessionEncrypted.Error(), ErrBootstrapSessionEncrypted)
			}
		}
	}
	if err := s.UnmarshalYAML(node); err != nil {
		return UISessionLifetime{}, err
	}
	return s.Effective(), nil
}

// ParseBootstrapClientCACert extracts and strictly validates the cleartext
// agent_identity.ca_cert ML-DSA-65 client CA certificate from a SOPS-encrypted
// YAML file without decrypting it. When agent_identity is omitted or null, it
// returns (nil, nil) so gateways without agent identity can start locked with
// an empty client CA pool. When agent_identity is present, locked startup
// requires ca_cert in cleartext so the agent listener can complete mTLS
// handshakes and answer HTTP 503 locked while ca_key and encrypted state remain
// sealed.
func ParseBootstrapClientCACert(encryptedYAML []byte) (*x509.Certificate, error) {
	root, err := decodeSingleMappingYAML(encryptedYAML, "bootstrap yaml")
	if err != nil {
		return nil, err
	}

	const (
		missingMsg   = `bootstrap yaml: agent_identity.ca_cert is required in cleartext for locked startup (place "# gateway-bootstrap" directly above ca_cert under agent_identity and re-encrypt with SOPS)`
		encryptedMsg = `bootstrap yaml: agent_identity.ca_cert must be unencrypted for locked startup (place "# gateway-bootstrap" directly above ca_cert under agent_identity and re-encrypt with SOPS)`
	)

	aiNode := findMappingValue(root, "agent_identity")
	if aiNode != nil && aiNode.Tag != "!!null" {
		if aiNode.Kind == yaml.ScalarNode && isSOPSEncryptedScalar(aiNode) {
			return nil, cfgval.Check(encryptedMsg, fmt.Errorf("%w: %s", ErrBootstrapCACertEncrypted, encryptedMsg))
		}
		if aiNode.Kind != yaml.MappingNode {
			const msg = "bootstrap yaml: agent_identity must be a mapping"
			return nil, cfgval.Check(msg, fmt.Errorf("%w: %s", ErrBootstrapCACertInvalid, msg))
		}
	}
	if aiNode == nil || aiNode.Tag == "!!null" {
		return nil, nil
	}

	certNode := findMappingValue(aiNode, "ca_cert")
	if certNode == nil || certNode.Tag == "!!null" {
		return nil, cfgval.Check(missingMsg, fmt.Errorf("%w: %s", ErrBootstrapCACertMissing, missingMsg))
	}
	if certNode.Kind != yaml.ScalarNode {
		const msg = "bootstrap yaml: agent_identity.ca_cert must be a PEM string"
		return nil, cfgval.Check(msg, fmt.Errorf("%w: %s", ErrBootstrapCACertInvalid, msg))
	}
	rawPEM := strings.TrimSpace(certNode.Value)
	if rawPEM == "" {
		return nil, cfgval.Check(missingMsg, fmt.Errorf("%w: %s", ErrBootstrapCACertMissing, missingMsg))
	}
	if isSOPSEncryptedScalar(certNode) {
		return nil, cfgval.Check(encryptedMsg, fmt.Errorf("%w: %s", ErrBootstrapCACertEncrypted, encryptedMsg))
	}

	cert, err := agentpki.ParseAndValidateCACert([]byte(rawPEM))
	if err != nil {
		return nil, cfgval.Check("bootstrap yaml: agent_identity.ca_cert is invalid", fmt.Errorf("%w: %w", ErrBootstrapCACertInvalid, err))
	}
	return cert, nil
}

func effectiveShamirThreshold(threshold, groupCount int) int {
	if threshold <= 0 {
		return max(1, groupCount)
	}
	return threshold
}

// ValidateSOPSMetadata inspects the SOPS metadata block without decrypting or
// contacting any external key service, refusing any key backends or recipients
// not listed in policy (§12a).
func ValidateSOPSMetadata(encryptedYAML []byte, policy LoadPolicy) error {
	if len(policy.AllowedKeyTypes) == 0 {
		return errors.New("sops policy: allowed_key_types must not be empty")
	}
	if len(policy.AllowedRecipients) == 0 {
		return errors.New("sops policy: allowed_recipients must not be empty")
	}

	allowedTypes := make(map[string]struct{}, len(policy.AllowedKeyTypes))
	for _, kt := range policy.AllowedKeyTypes {
		kt = strings.TrimSpace(kt)
		if kt == "" {
			return errors.New("sops policy: empty allowed key type")
		}
		allowedTypes[kt] = struct{}{}
	}
	allowedRecipients := make(map[string]struct{}, len(policy.AllowedRecipients))
	for _, r := range policy.AllowedRecipients {
		r = strings.TrimSpace(r)
		if r == "" {
			return errors.New("sops policy: empty allowed recipient")
		}
		allowedRecipients[r] = struct{}{}
	}

	root, err := decodeSingleMappingYAML(encryptedYAML, "sops metadata")
	if err != nil {
		return err
	}

	sopsNode := findMappingValue(root, "sops")
	if sopsNode == nil || sopsNode.Kind != yaml.MappingNode {
		return errors.New("sops metadata: missing top-level sops block")
	}

	for i := 0; i+1 < len(sopsNode.Content); i += 2 {
		key := sopsNode.Content[i].Value
		val := sopsNode.Content[i+1]
		if _, isMeta := knownSOPSMetadataFields[key]; isMeta {
			if key == "key_groups" && val.Kind == yaml.SequenceNode {
				for idx, groupNode := range val.Content {
					if groupNode.Kind != yaml.MappingNode {
						return fmt.Errorf("sops metadata: key_groups[%d] must be a mapping", idx)
					}
					for j := 0; j+1 < len(groupNode.Content); j += 2 {
						gk := groupNode.Content[j].Value
						gv := groupNode.Content[j+1]
						if isNullOrEmptySequence(gv) {
							continue
						}
						if _, ok := allowedTypes[gk]; !ok {
							return cfgval.Check("SOPS metadata: key backend is outside the allowlist", fmt.Errorf("sops metadata: disallowed key backend %q in key_groups[%d]", gk, idx))
						}
					}
				}
			}
			continue
		}
		if isNullOrEmptySequence(val) {
			continue
		}
		if _, ok := allowedTypes[key]; !ok {
			return cfgval.Check("SOPS metadata: key backend is outside the allowlist", fmt.Errorf("sops metadata: disallowed key backend %q", key))
		}
	}

	store := sopsyaml.NewStore(&sopsconfig.YAMLStoreConfig{})
	tree, err := store.LoadEncryptedFile(encryptedYAML)
	if err != nil {
		return fmt.Errorf("sops metadata: load encrypted tree: %w", err)
	}
	if strings.TrimSpace(tree.Metadata.MessageAuthenticationCode) == "" {
		return cfgval.Check("SOPS metadata: missing MAC", errors.New("sops metadata: missing MAC"))
	}

	minGroups := max(1, policy.MinKeyGroups)
	if len(tree.Metadata.KeyGroups) < minGroups {
		return cfgval.Check("SOPS metadata: key group count is below the policy minimum", fmt.Errorf("sops metadata: found %d key group(s), require at least %d", len(tree.Metadata.KeyGroups), minGroups))
	}
	if policy.MinShamirThreshold > 0 {
		effThreshold := effectiveShamirThreshold(tree.Metadata.ShamirThreshold, len(tree.Metadata.KeyGroups))
		if effThreshold < policy.MinShamirThreshold {
			return cfgval.Check("SOPS metadata: shamir_threshold is below the policy minimum", fmt.Errorf("sops metadata: shamir_threshold %d is below required minimum %d", effThreshold, policy.MinShamirThreshold))
		}
	}

	for gIdx, group := range tree.Metadata.KeyGroups {
		if len(group) == 0 {
			return fmt.Errorf("sops metadata: key group %d is empty", gIdx)
		}
		for _, mk := range group {
			kt := mk.TypeToIdentifier()
			if _, ok := allowedTypes[kt]; !ok {
				return cfgval.Check("SOPS metadata: key type is outside the allowlist", fmt.Errorf("sops metadata: disallowed key type %q in key group %d", kt, gIdx))
			}
			recipient := mk.ToString()
			if _, ok := allowedRecipients[recipient]; !ok {
				return cfgval.Check("SOPS metadata: recipient is outside the allowlist", fmt.Errorf("sops metadata: disallowed recipient %q in key group %d", recipient, gIdx))
			}
		}
	}

	return nil
}

func findMappingValue(mapping *yaml.Node, key string) *yaml.Node {
	for i := 0; i+1 < len(mapping.Content); i += 2 {
		if mapping.Content[i].Value == key {
			return mapping.Content[i+1]
		}
	}
	return nil
}

func isNullOrEmptySequence(n *yaml.Node) bool {
	if n == nil {
		return true
	}
	if n.Kind == yaml.ScalarNode && (n.Tag == "!!null" || n.Value == "") {
		return true
	}
	if n.Kind == yaml.SequenceNode && len(n.Content) == 0 {
		return true
	}
	return false
}

// HasSymRecipient reports whether the SOPS metadata of encryptedYAML lists any
// age-plugin-sym (`age1sym1…`) recipient, without decrypting (§12a).
func HasSymRecipient(encryptedYAML []byte) (bool, error) {
	store := sopsyaml.NewStore(&sopsconfig.YAMLStoreConfig{})
	tree, err := store.LoadEncryptedFile(encryptedYAML)
	if err != nil {
		return false, fmt.Errorf("inspect sops recipients: %w", err)
	}
	for _, group := range tree.Metadata.KeyGroups {
		for _, mk := range group {
			if strings.HasPrefix(mk.ToString(), "age1sym1") {
				return true, nil
			}
		}
	}
	return false, nil
}

func parseAgeIdentities(text string) ([]age.Identity, error) {
	var out []age.Identity
	for line := range strings.SplitSeq(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		id, err := parseNativeIdentity(line)
		if err != nil {
			wipeIdentities(out)
			return nil, fmt.Errorf("parse age identity: %w", err)
		}
		out = append(out, id)
	}
	return out, nil
}

// ageKeyServiceServer is a local SOPS KeyServiceServer that injects parsed age
// identities directly into sops/v3/age.MasterKey via ParsedIdentities.ApplyToMasterKey,
// never touching SOPS_AGE_KEY in the process environment and never spawning an
// external age plugin subprocess (§12a).
type ageKeyServiceServer struct {
	keyservice.Server
	identities sopsage.ParsedIdentities
}

func (s *ageKeyServiceServer) Decrypt(ctx context.Context, req *keyservice.DecryptRequest) (*keyservice.DecryptResponse, error) {
	if ak, ok := req.Key.KeyType.(*keyservice.Key_AgeKey); ok {
		var ids sopsage.ParsedIdentities
		for _, id := range s.identities {
			if recipient := identityRecipient(id); recipient == "" || recipient == ak.AgeKey.Recipient {
				ids = append(ids, id)
			}
		}
		defer clear(ids)
		if len(ids) == 0 {
			return nil, errors.New("no identities for SOPS age recipient")
		}
		mk := &sopsage.MasterKey{
			Recipient:    ak.AgeKey.Recipient,
			EncryptedKey: string(req.Ciphertext),
		}
		ids.ApplyToMasterKey(mk)
		defer sopsage.ParsedIdentities(nil).ApplyToMasterKey(mk)
		plain, err := mk.Decrypt()
		if err != nil {
			return nil, err
		}
		return &keyservice.DecryptResponse{Plaintext: plain}, nil
	}
	return s.Server.Decrypt(ctx, req)
}

func decryptInMemory(encryptedYAML []byte, identities []age.Identity) ([]byte, error) {
	sopsEnvMu.Lock()
	defer sopsEnvMu.Unlock()

	// Clear SOPS_* variables. The local age key service supplies identities
	// explicitly, so it never looks for fallback keys in the home directory.
	for _, kv := range os.Environ() {
		name, _, ok := strings.Cut(kv, "=")
		if ok && strings.HasPrefix(name, "SOPS_") {
			_ = os.Unsetenv(name)
		}
	}

	parsed := sopsage.ParsedIdentities(slices.Clone(identities))
	defer clear(parsed)

	store := sopsyaml.NewStore(&sopsconfig.YAMLStoreConfig{})
	tree, err := store.LoadEncryptedFile(encryptedYAML)
	if err != nil {
		return nil, err
	}

	ks := keyservice.NewCustomLocalClient(&ageKeyServiceServer{identities: parsed})
	key, err := tree.Metadata.GetDataKeyWithKeyServices([]keyservice.KeyServiceClient{ks}, nil)
	if err != nil {
		return nil, err
	}
	defer clear(key)

	cipher := sopsaes.NewCipher()
	mac, err := tree.Decrypt(key, cipher)
	if err != nil {
		return nil, err
	}
	originalMac, err := cipher.Decrypt(
		tree.Metadata.MessageAuthenticationCode,
		key,
		tree.Metadata.LastModified.Format(time.RFC3339),
	)
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt original mac: %w", err)
	}
	if originalMac != mac {
		return nil, errors.New("failed to verify sops data integrity mac")
	}

	return store.EmitPlainFile(tree.Branches)
}
