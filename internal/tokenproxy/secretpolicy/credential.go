package secretpolicy

import (
	"cmp"
	"maps"
	"slices"
	"strings"

	"github.com/rot256/agent-oidc-gateway/internal/bearer"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
)

// CatalogSecrets builds the grantval.Catalog Secrets entry: secret name -> set
// of canonical origins. Destinations that do not canonicalize are skipped,
// since configs built without Validate may hold raw origins. The result is
// never nil.
func CatalogSecrets(secrets map[string]SecretConfig) map[string]map[string]struct{} {
	out := make(map[string]map[string]struct{}, len(secrets))
	for secName, sec := range secrets {
		dests := make(map[string]struct{}, len(sec.Destinations))
		for _, d := range sec.Destinations {
			if canon, err := CanonicalHTTPSOrigin(d); err == nil {
				dests[canon] = struct{}{}
			}
		}
		if len(dests) != 0 {
			out[secName] = dests
		}
	}
	return out
}

// Injection is what the forward proxy needs to use one secret toward one
// destination.
type Injection struct {
	Value      secret.String
	Inject     InjectConfig
	UpstreamCA string
	Upgrade    bool
}

// Resolve looks up the secret name and returns its injection for the
// canonical destination, or false when the secret or destination is absent.
func Resolve(secrets map[string]SecretConfig, name, destination string) (Injection, bool) {
	sec, ok := secrets[name]
	if !ok || !slices.Contains(sec.Destinations, destination) {
		return Injection{}, false
	}
	return Injection{
		Value:      sec.Value,
		Inject:     sec.Inject,
		UpstreamCA: sec.CAForDestination(destination),
		Upgrade:    sec.Upgrade,
	}, true
}

// ParseHeaderTemplate parses a configured inject header line into a
// bearer.HeaderTemplate with its canonical header name and literal prefix and
// suffix around the single {} placeholder.
func ParseHeaderTemplate(raw string) (bearer.HeaderTemplate, error) {
	canon, format, err := ParseInjectHeader(raw)
	if err != nil {
		return bearer.HeaderTemplate{}, err
	}
	prefix, suffix, _ := strings.Cut(format, "{}")
	return bearer.HeaderTemplate{
		Header: canon,
		Prefix: prefix,
		Suffix: suffix,
	}, nil
}

// SortHeaderTemplates orders header templates deterministically by canonical
// header name, prefix, and suffix.
func SortHeaderTemplates(templates []bearer.HeaderTemplate) {
	slices.SortFunc(templates, func(a, b bearer.HeaderTemplate) int {
		if c := cmp.Compare(a.Header, b.Header); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Prefix, b.Prefix); c != 0 {
			return c
		}
		return cmp.Compare(a.Suffix, b.Suffix)
	})
}

// InjectionHeaders returns the sorted, deduplicated injection header templates
// configured across forwarding secrets.
func InjectionHeaders(secrets map[string]SecretConfig) []bearer.HeaderTemplate {
	seen := make(map[bearer.HeaderTemplate]struct{}, len(secrets))
	for _, sec := range secrets {
		if len(sec.Destinations) == 0 || strings.TrimSpace(sec.Inject.Header) == "" {
			continue
		}
		if tmpl, err := ParseHeaderTemplate(sec.Inject.Header); err == nil {
			seen[tmpl] = struct{}{}
		}
	}
	out := make([]bearer.HeaderTemplate, 0, len(seen))
	for h := range seen {
		out = append(out, h)
	}
	SortHeaderTemplates(out)
	return out
}

// SecretCapability describes a registered tokenized secret without its value.
type SecretCapability struct {
	Name         string   `json:"name"`
	Destinations []string `json:"destinations"`
	Description  string   `json:"description,omitempty"`
	Upgrade      bool     `json:"upgrade,omitempty"`
	Raw          bool     `json:"raw,omitempty"`
}

// Capabilities describes the registered secrets for the capabilities
// listing, sorted by name, with sorted copies of the configured destinations.
func Capabilities(secrets map[string]SecretConfig) []SecretCapability {
	out := make([]SecretCapability, 0, len(secrets))
	for name, sec := range secrets {
		dests := append([]string(nil), sec.Destinations...)
		slices.Sort(dests)
		out = append(out, SecretCapability{
			Name:         name,
			Destinations: dests,
			Description:  sec.Description,
			Upgrade:      sec.Upgrade,
			Raw:          sec.Raw,
		})
	}
	slices.SortFunc(out, func(a, b SecretCapability) int {
		return cmp.Compare(a.Name, b.Name)
	})
	return out
}

// ForwardingChanged reports whether a grant for secret name at the canonical
// destination no longer matches its forwarding configuration after a reload
// from old to next. It is true when the secret is missing from either side,
// when the destination no longer resolves in next, or when the injection
// header, upgrade or raw flag or the CA selected for the destination differs. The
// selected CA is the destination's own CA when configured, otherwise the
// secret-level upstream CA (see Resolve).
//
// Value rotation is transparent, and the description and any issue defaults
// affect new requests only, so neither counts as a change. The old side's
// Resolve result is deliberately ignored: a destination that was already
// absent from old compares as the zero upstream CA.
func ForwardingChanged(old, next map[string]SecretConfig, name, destination string) bool {
	before, beforeOK := old[name]
	after, afterOK := next[name]
	oldTarget, _ := Resolve(old, name, destination)
	newTarget, ok := Resolve(next, name, destination)
	return !beforeOK || !afterOK || !ok || before.Inject != after.Inject ||
		before.Upgrade != after.Upgrade || before.Raw != after.Raw || oldTarget.UpstreamCA != newTarget.UpstreamCA
}

// RawBackingChanged reports a material change to the named raw secret.
// Destination order and the description do not affect its backing.
func RawBackingChanged(old, next map[string]SecretConfig, name string) bool {
	before, beforeOK := old[name]
	after, afterOK := next[name]
	if !beforeOK || !afterOK || !before.Raw || !after.Raw ||
		!before.Value.Equal(after.Value) || before.Inject != after.Inject ||
		before.Upgrade != after.Upgrade || before.UpstreamCA != after.UpstreamCA ||
		!maps.Equal(before.DestinationCAs, after.DestinationCAs) {
		return true
	}
	if slices.Equal(before.Destinations, after.Destinations) {
		return false
	}
	oldDests, nextDests := slices.Clone(before.Destinations), slices.Clone(after.Destinations)
	slices.Sort(oldDests)
	slices.Sort(nextDests)
	return !slices.Equal(oldDests, nextDests)
}
