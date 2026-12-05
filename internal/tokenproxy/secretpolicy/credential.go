package secretpolicy

import (
	"cmp"
	"slices"
	"time"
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
		out[secName] = dests
	}
	return out
}

// GrantDefaults returns the per-secret default grant lifetime and refresh
// setting of the secret name; zero and nil when it is not configured or does
// not set them.
func GrantDefaults(secrets map[string]SecretConfig, name string) (time.Duration, *bool) {
	sec, ok := secrets[name]
	if !ok {
		return 0, nil
	}
	return sec.Lifetime.Std(), sec.Refresh
}

// Injection is what the forward proxy needs to use one secret toward one
// destination.
type Injection struct {
	Value      string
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

// SecretCapability describes a registered tokenized secret without its value.
type SecretCapability struct {
	Name         string   `json:"name"`
	Destinations []string `json:"destinations"`
	Description  string   `json:"description,omitempty"`
	Upgrade      bool     `json:"upgrade,omitempty"`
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
		})
	}
	slices.SortFunc(out, func(a, b SecretCapability) int {
		return cmp.Compare(a.Name, b.Name)
	})
	return out
}
