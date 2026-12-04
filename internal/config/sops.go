package config

import (
	"bytes"
	"context"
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
	sopsyaml "github.com/getsops/sops/v3/stores/yaml"
	"github.com/rot256/age-plugin-sym/sym"
	"go.yaml.in/yaml/v3"
)

// ErrPassphraseRequired indicates that one or more configured identity providers
// require interactive unlock input (a passphrase or a pasted age secret key)
// before the config can be decrypted.
var ErrPassphraseRequired = errors.New("unlock key required to open age identity")

// sopsEnvMu serializes in-process environment sanitization around sops/v3/decrypt.
var sopsEnvMu sync.Mutex

// UnlockInput carries one-time interactive credentials entered on the unlock
// form (§12a). Callers must discard it immediately after decryption.
// HasPassphrase distinguishes an explicitly submitted empty passphrase ("")
// from no passphrase submission at all.
type UnlockInput struct {
	HasPassphrase bool
	Passphrase    string
	AgeSecretKey  string
}

// IdentityProvider supplies one or more parsed age.Identity values for SOPS
// decryption (§12a). Returning age.Identity directly lets in-process plugin
// identities (such as age-plugin-sym) run without spawning a plugin binary or
// touching SOPS_AGE_KEY in the process environment.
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
// DecryptAndLoad always wipes the passphrase buffer after the unlock attempt,
// whether decryption succeeds or fails (§12a).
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
	if !in.HasPassphrase && in.Passphrase == "" {
		return nil, ErrPassphraseRequired
	}
	// Pass the bytes verbatim with no trimming or newline stripping; NewPassphrase
	// retains raw directly so Wipe() clears this single copy after decryption.
	pass := sym.NewPassphrase([]byte(in.Passphrase))
	return []age.Identity{symWipeIdentity{
		Identity: sym.NewIdentity(pass),
		pass:     pass,
	}}, nil
}

// UIKeyIdentityProvider accepts a pasted age secret key (`AGE-SECRET-KEY-1...`)
// entered on the unlock page, provided its public recipient is in
// AllowedRecipients (§12a).
type UIKeyIdentityProvider struct {
	AllowedRecipients []string
}

func (p UIKeyIdentityProvider) Name() string           { return "ui-age-key" }
func (p UIKeyIdentityProvider) NeedsInteractive() bool { return true }

func (p UIKeyIdentityProvider) Identities(in UnlockInput) ([]age.Identity, error) {
	key := strings.TrimSpace(in.AgeSecretKey)
	if key == "" {
		return nil, ErrPassphraseRequired
	}
	parsed, err := age.ParseX25519Identity(key)
	if err != nil {
		return nil, fmt.Errorf("invalid age secret key: %w", err)
	}
	pub := parsed.Recipient().String()
	if len(p.AllowedRecipients) > 0 && !slices.Contains(p.AllowedRecipients, pub) {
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
	Policy LoadPolicy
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
	if !u.HasPassphrase && u.Passphrase == "" && o.Passphrase != "" {
		u.Passphrase = o.Passphrase
		u.HasPassphrase = true
	}
	if u.Passphrase != "" {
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
		case PassphraseIdentityProvider, *PassphraseIdentityProvider:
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
			if xid, ok := id.(*age.X25519Identity); ok {
				loadedRecipients[xid.Recipient().String()] = struct{}{}
			}
		}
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

// LoadFile reads a SOPS-encrypted YAML file from disk, verifies its SOPS metadata
// against opts.Policy, decrypts it in memory, and strictly parses Config.
func LoadFile(path string, opts LoadOptions) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config file: %w", err)
	}
	return DecryptAndLoad(raw, opts)
}

// DecryptAndLoad verifies the encrypted YAML's SOPS metadata, collects identities
// from configured providers, sanitizes SOPS_* environment variables, decrypts in
// memory via getsops/sops/v3/decrypt, and strictly parses the decrypted YAML.
//
// When an interactive provider is configured, a missing or unreadable
// non-interactive identity file contributes zero identities so the gateway can
// start locked and fall back to passphrase/UI unlock (§12a).
func DecryptAndLoad(encryptedYAML []byte, opts LoadOptions) (*Config, error) {
	if err := ValidateSOPSMetadata(encryptedYAML, opts.Policy); err != nil {
		return nil, err
	}

	unlock := opts.effectiveUnlock()
	hasInteractive := opts.HasInteractiveProvider()
	hasInteractiveInput := unlock.HasPassphrase || strings.TrimSpace(unlock.AgeSecretKey) != ""

	var identities []age.Identity
	defer func() {
		for _, id := range identities {
			if w, ok := id.(interface{ Wipe() }); ok {
				w.Wipe()
			}
		}
		clear(identities)
	}()
	var deferredInteractive bool
	var interactiveErrs []error

	for _, p := range opts.allProviders() {
		if p.NeedsInteractive() {
			if !hasInteractiveInput {
				deferredInteractive = true
				continue
			}
			ids, err := p.Identities(unlock)
			if err != nil {
				if errors.Is(err, ErrPassphraseRequired) {
					continue
				}
				interactiveErrs = append(interactiveErrs, fmt.Errorf("identity provider %s: %w", p.Name(), err))
				continue
			}
			identities = append(identities, ids...)
			continue
		}
		ids, err := p.Identities(UnlockInput{})
		if err != nil {
			if hasInteractive {
				// Allow fallback to interactive unlock when a file identity is
				// missing or unreadable (e.g. "(TPM and container key) or passphrase").
				continue
			}
			return nil, fmt.Errorf("identity provider %s: %w", p.Name(), err)
		}
		identities = append(identities, ids...)
	}

	if len(interactiveErrs) > 0 && len(identities) == 0 {
		return nil, errors.Join(interactiveErrs...)
	}
	if len(identities) == 0 && deferredInteractive {
		return nil, ErrPassphraseRequired
	}

	plaintext, err := decryptInMemory(encryptedYAML, identities)
	if err != nil {
		if deferredInteractive {
			return nil, fmt.Errorf("%w: %v", ErrPassphraseRequired, err)
		}
		if len(interactiveErrs) > 0 {
			return nil, fmt.Errorf("%w; sops decrypt: %v", errors.Join(interactiveErrs...), err)
		}
		return nil, fmt.Errorf("sops decrypt: %w", err)
	}
	defer clear(plaintext)

	return ParseStrict(plaintext)
}

// BootstrapStatusPage holds the unencrypted fields needed to bind both the
// UI listener and the agent MCP listener and to authenticate UI login while
// the SOPS config is still locked (§5.6, §5.7, §10b, §12a).
type BootstrapStatusPage struct {
	Instance            string
	ListenAddr          string
	ListenCert          string
	ListenKey           string
	Addr                string
	Cert                string
	Key                 string
	BaseURL             string
	UIClientID          string
	Issuer              string
	ClientSecret        string
	GroupsClaim         string
	GroupsScope         string
	UsernameClaim       string
	UsernameClaimUnique bool
	UnlockPrincipals    []string
	Clients             map[string]ClientConfig
}

// ParseBootstrapStatusPage extracts the unencrypted listener and public Pocket
// ID UI-login fields from a SOPS-encrypted YAML file without decrypting it.
// Any encrypted ("ENC[...]") value at these paths is rejected.
func ParseBootstrapStatusPage(encryptedYAML []byte) (BootstrapStatusPage, error) {
	var doc yaml.Node
	dec := yaml.NewDecoder(bytes.NewReader(encryptedYAML))
	if err := dec.Decode(&doc); err != nil {
		return BootstrapStatusPage{}, fmt.Errorf("parse bootstrap yaml: %w", err)
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return BootstrapStatusPage{}, errors.New("bootstrap yaml root must be a mapping")
	}
	root := doc.Content[0]
	spNode := findMappingValue(root, "status_page")
	if spNode == nil || spNode.Kind != yaml.MappingNode {
		return BootstrapStatusPage{}, errors.New("bootstrap yaml: missing status_page mapping")
	}
	getPlainFrom := func(mapping *yaml.Node, prefix, key string, required bool) (string, error) {
		if mapping == nil {
			if !required {
				return "", nil
			}
			return "", fmt.Errorf("bootstrap yaml: %s%s is required", prefix, key)
		}
		n := findMappingValue(mapping, key)
		if n == nil || n.Kind != yaml.ScalarNode {
			if !required {
				return "", nil
			}
			return "", fmt.Errorf("bootstrap yaml: %s%s is required", prefix, key)
		}
		v := strings.TrimSpace(n.Value)
		if v == "" {
			if !required {
				return "", nil
			}
			return "", fmt.Errorf("bootstrap yaml: %s%s is required", prefix, key)
		}
		if strings.HasPrefix(v, "ENC[") {
			return "", fmt.Errorf("bootstrap yaml: %s%s must be unencrypted", prefix, key)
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
			if err := validateHostPort("listen.addr", listenAddr); err != nil {
				return BootstrapStatusPage{}, err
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
			if v != "" && !strings.HasPrefix(v, "ENC[") {
				listenKey = v
			}
		}
	}

	addr, err := getPlainFrom(spNode, "status_page.", "addr", true)
	if err != nil {
		return BootstrapStatusPage{}, err
	}
	if err := validateHostPort("status_page.addr", addr); err != nil {
		return BootstrapStatusPage{}, err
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
	uiClientID, err := getPlainFrom(spNode, "status_page.", "ui_client_id", false)
	if err != nil {
		return BootstrapStatusPage{}, err
	}
	var issuer, idpClientID, clientSecret, groupsClaim, groupsScope, usernameClaim string
	var usernameClaimUnique bool
	if idpNode := findMappingValue(root, "idp"); idpNode != nil && idpNode.Kind == yaml.MappingNode {
		issuer, _ = getPlainFrom(idpNode, "idp.", "issuer", false)
		idpClientID, _ = getPlainFrom(idpNode, "idp.", "client_id", false)
		clientSecret, _ = getPlainFrom(idpNode, "idp.", "client_secret", false)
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
			return BootstrapStatusPage{}, errors.New("bootstrap yaml: unlock must be a list of principals (user:<name> or idp:<group>)")
		}
		for _, item := range unlockNode.Content {
			v := strings.TrimSpace(item.Value)
			if strings.HasPrefix(v, "ENC[") {
				return BootstrapStatusPage{}, errors.New("bootstrap yaml: unlock must be unencrypted")
			}
			if err := ValidatePrincipal(v); err != nil {
				return BootstrapStatusPage{}, fmt.Errorf("bootstrap yaml: unlock: %w", err)
			}
			unlockPrincipals = append(unlockPrincipals, v)
		}
	}

	var bootstrapClients map[string]ClientConfig
	if clientsNode := findMappingValue(root, "clients"); clientsNode != nil && clientsNode.Kind == yaml.MappingNode {
		parsed := make(map[string]ClientConfig, len(clientsNode.Content)/2)
		encrypted := false
		for i := 0; i+1 < len(clientsNode.Content); i += 2 {
			name := strings.TrimSpace(clientsNode.Content[i].Value)
			valNode := clientsNode.Content[i+1]
			if valNode.Kind != yaml.MappingNode {
				encrypted = true
				break
			}
			hashNode := findMappingValue(valNode, "token_hash")
			if hashNode == nil || hashNode.Kind != yaml.ScalarNode {
				encrypted = true
				break
			}
			rawHash := strings.TrimSpace(hashNode.Value)
			if strings.HasPrefix(rawHash, "ENC[") {
				encrypted = true
				break
			}
			if err := validateClientName(name); err != nil {
				return BootstrapStatusPage{}, fmt.Errorf("bootstrap yaml: clients: %w", err)
			}
			digest, err := ParseClientTokenHash(rawHash)
			if err != nil {
				return BootstrapStatusPage{}, fmt.Errorf("bootstrap yaml: clients.%s: %w", name, err)
			}
			parsed[name] = ClientConfig{TokenHash: rawHash, digest: digest, parsed: true}
		}
		if !encrypted && len(parsed) > 0 {
			bootstrapClients = parsed
		}
	}

	return BootstrapStatusPage{
		Instance:            instance,
		ListenAddr:          listenAddr,
		ListenCert:          listenCert,
		ListenKey:           listenKey,
		Addr:                addr,
		Cert:                certPath,
		Key:                 keyPath,
		BaseURL:             baseURL,
		UIClientID:          uiClientID,
		Issuer:              issuer,
		ClientSecret:        clientSecret,
		GroupsClaim:         groupsClaim,
		GroupsScope:         groupsScope,
		UsernameClaim:       usernameClaim,
		UsernameClaimUnique: usernameClaimUnique,
		UnlockPrincipals:    unlockPrincipals,
		Clients:             bootstrapClients,
	}, nil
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

	var doc yaml.Node
	dec := yaml.NewDecoder(bytes.NewReader(encryptedYAML))
	if err := dec.Decode(&doc); err != nil {
		return fmt.Errorf("sops metadata: parse yaml: %w", err)
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return errors.New("sops metadata: yaml must contain a single document")
		}
		return fmt.Errorf("sops metadata: trailing yaml content: %w", err)
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return errors.New("sops metadata: yaml root must be a mapping")
	}
	if err := checkNoDuplicateKeys(&doc, ""); err != nil {
		return fmt.Errorf("sops metadata: %w", err)
	}

	sopsNode := findMappingValue(doc.Content[0], "sops")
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
							return fmt.Errorf("sops metadata: disallowed key backend %q in key_groups[%d]", gk, idx)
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
			return fmt.Errorf("sops metadata: disallowed key backend %q", key)
		}
	}

	store := sopsyaml.NewStore(&sopsconfig.YAMLStoreConfig{})
	tree, err := store.LoadEncryptedFile(encryptedYAML)
	if err != nil {
		return fmt.Errorf("sops metadata: load encrypted tree: %w", err)
	}
	if strings.TrimSpace(tree.Metadata.MessageAuthenticationCode) == "" {
		return errors.New("sops metadata: missing MAC")
	}

	minGroups := max(1, policy.MinKeyGroups)
	if len(tree.Metadata.KeyGroups) < minGroups {
		return fmt.Errorf("sops metadata: found %d key group(s), require at least %d", len(tree.Metadata.KeyGroups), minGroups)
	}
	if policy.MinShamirThreshold > 0 {
		effThreshold := effectiveShamirThreshold(tree.Metadata.ShamirThreshold, len(tree.Metadata.KeyGroups))
		if effThreshold < policy.MinShamirThreshold {
			return fmt.Errorf("sops metadata: shamir_threshold %d is below required minimum %d", effThreshold, policy.MinShamirThreshold)
		}
	}

	for gIdx, group := range tree.Metadata.KeyGroups {
		if len(group) == 0 {
			return fmt.Errorf("sops metadata: key group %d is empty", gIdx)
		}
		for _, mk := range group {
			kt := mk.TypeToIdentifier()
			if _, ok := allowedTypes[kt]; !ok {
				return fmt.Errorf("sops metadata: disallowed key type %q in key group %d", kt, gIdx)
			}
			recipient := mk.ToString()
			if _, ok := allowedRecipients[recipient]; !ok {
				return fmt.Errorf("sops metadata: disallowed recipient %q in key group %d", recipient, gIdx)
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
		id, err := age.ParseX25519Identity(line)
		if err != nil {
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
		if len(s.identities) == 0 {
			return nil, errors.New("no age identities provided")
		}
		mk := &sopsage.MasterKey{
			Recipient:    ak.AgeKey.Recipient,
			EncryptedKey: string(req.Ciphertext),
		}
		s.identities.ApplyToMasterKey(mk)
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

	// Environment hygiene: clear every SOPS_* variable and redirect HOME /
	// XDG_CONFIG_HOME so no fallback lookup path can read external keys or
	// execute SOPS_AGE_KEY_CMD / SOPS_AGE_SSH_PRIVATE_KEY_CMD (§12a).
	for _, kv := range os.Environ() {
		name, _, ok := strings.Cut(kv, "=")
		if ok && strings.HasPrefix(name, "SOPS_") {
			_ = os.Unsetenv(name)
		}
	}

	prevHome, hadHome := os.LookupEnv("HOME")
	prevXDG, hadXDG := os.LookupEnv("XDG_CONFIG_HOME")
	_ = os.Setenv("HOME", "/nonexistent-gateway-sops-home")
	_ = os.Setenv("XDG_CONFIG_HOME", "/nonexistent-gateway-sops-home")
	defer func() {
		if hadHome {
			_ = os.Setenv("HOME", prevHome)
		} else {
			_ = os.Unsetenv("HOME")
		}
		if hadXDG {
			_ = os.Setenv("XDG_CONFIG_HOME", prevXDG)
		} else {
			_ = os.Unsetenv("XDG_CONFIG_HOME")
		}
	}()

	parsed := sopsage.ParsedIdentities(append([]age.Identity(nil), identities...))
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
