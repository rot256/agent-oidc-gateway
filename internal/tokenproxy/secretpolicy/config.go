package secretpolicy

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"net/textproto"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"

	"github.com/rot256/agent-oidc-gateway/internal/config/cfgval"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
)

// MaxRawValueBytes bounds one secret value at configuration and delivery.
const MaxRawValueBytes = 64 << 10

// InjectConfig specifies how a tokenized secret is injected into an upstream request (§6a).
type InjectConfig struct {
	Header string `yaml:"header"`
}

// SecretConfig describes a registered tokenized API secret (§6a).
type SecretConfig struct {
	Value          secret.String     `yaml:"value"`
	Description    string            `yaml:"description,omitempty"`
	Destinations   []string          `yaml:"destinations"`
	DestinationCAs map[string]string `yaml:"destination_cas,omitempty"`
	UpstreamCA     string            `yaml:"upstream_ca,omitempty"`
	Inject         InjectConfig      `yaml:"inject"`
	Upgrade        bool              `yaml:"upgrade,omitempty"`
	Raw            bool              `yaml:"raw,omitempty"`
}

func mustMarshalNode(n *yaml.Node) []byte {
	b, _ := yaml.Marshal(n)
	return b
}

// UnmarshalYAML accepts destinations as either plain "https://host[:port]" strings
// or "{ origin: https://host[:port], ca: PEM }" objects while preserving strict
// decoding of all other SecretConfig fields.
func (s *SecretConfig) UnmarshalYAML(value *yaml.Node) error {
	if value.Kind != yaml.MappingNode {
		return errors.New("secret config must be a YAML mapping")
	}

	rewritten := *value
	rewritten.Content = make([]*yaml.Node, len(value.Content))
	copy(rewritten.Content, value.Content)

	var inlineCAs map[string]string
	for i := 0; i+1 < len(rewritten.Content); i += 2 {
		field := rewritten.Content[i].Value
		if field == "lifetime" || field == "refresh" {
			return fmt.Errorf("secret %s was removed; set it per pair in request_access", field)
		}
		if field == "raw" && rewritten.Content[i+1].Tag != "!!bool" {
			return errors.New("secret raw must be a boolean")
		}
		if field != "destinations" {
			continue
		}
		destNode := rewritten.Content[i+1]
		if destNode.Kind == yaml.ScalarNode && destNode.Tag == "!!null" {
			continue
		}
		if destNode.Kind != yaml.SequenceNode {
			return errors.New("secret destinations must be a sequence")
		}
		seqCopy := *destNode
		seqCopy.Content = make([]*yaml.Node, len(destNode.Content))
		for j, item := range destNode.Content {
			switch item.Kind {
			case yaml.ScalarNode:
				seqCopy.Content[j] = item
			case yaml.MappingNode:
				var entry struct {
					Origin string `yaml:"origin"`
					CA     string `yaml:"ca,omitempty"`
				}
				dec := yaml.NewDecoder(bytes.NewReader(mustMarshalNode(item)))
				dec.KnownFields(true)
				if err := dec.Decode(&entry); err != nil {
					return fmt.Errorf("decode destination entry: %w", err)
				}
				if strings.TrimSpace(entry.Origin) == "" {
					return errors.New("destination object requires origin")
				}
				if strings.TrimSpace(entry.CA) != "" {
					if inlineCAs == nil {
						inlineCAs = make(map[string]string)
					}
					if _, dup := inlineCAs[entry.Origin]; dup {
						return fmt.Errorf("duplicate destination CA for %q", entry.Origin)
					}
					inlineCAs[entry.Origin] = entry.CA
				}
				seqCopy.Content[j] = &yaml.Node{
					Kind:  yaml.ScalarNode,
					Tag:   "!!str",
					Value: entry.Origin,
				}
			default:
				return errors.New("each destination must be an origin string or {origin, ca} mapping")
			}
		}
		rewritten.Content[i+1] = &seqCopy
	}

	type plainSecretConfig SecretConfig
	var decoded plainSecretConfig
	dec := yaml.NewDecoder(bytes.NewReader(mustMarshalNode(&rewritten)))
	dec.KnownFields(true)
	if err := dec.Decode(&decoded); err != nil {
		return err
	}
	*s = SecretConfig(decoded)
	if s.Raw && len(s.Destinations) == 0 {
		for i := 0; i < len(value.Content); i += 2 {
			switch value.Content[i].Value {
			case "inject", "upstream_ca", "destination_cas", "upgrade":
				return errors.New("secret forwarding settings require destinations")
			}
		}
	}

	if len(inlineCAs) > 0 {
		if s.DestinationCAs == nil {
			s.DestinationCAs = make(map[string]string, len(inlineCAs))
		}
		for origin, ca := range inlineCAs {
			if _, exists := s.DestinationCAs[origin]; exists {
				return fmt.Errorf("duplicate CA configured for destination %q", origin)
			}
			s.DestinationCAs[origin] = ca
		}
	}
	return nil
}

// CAForDestination returns the pinned CA PEM for canonicalOrigin if one is
// configured on this secret (per-destination CA takes precedence over upstream_ca).
func (s SecretConfig) CAForDestination(canonicalOrigin string) string {
	if ca, ok := s.DestinationCAs[canonicalOrigin]; ok && strings.TrimSpace(ca) != "" {
		return ca
	}
	for origin, ca := range s.DestinationCAs {
		if strings.TrimSpace(ca) == "" {
			continue
		}
		if canon, err := CanonicalHTTPSOrigin(origin); err == nil && canon == canonicalOrigin {
			return ca
		}
	}
	if strings.TrimSpace(s.UpstreamCA) != "" {
		return s.UpstreamCA
	}
	return ""
}

// ValidateSecrets validates the `secrets` configuration and rewrites each entry
// in place with its canonical destinations, destination CA keys and inject
// header. Errors carry the "config: secrets..." text config.Validate reports.
func ValidateSecrets(secrets map[string]SecretConfig) error {
	for secName, sec := range secrets {
		if !reSecretName.MatchString(secName) {
			return fmt.Errorf("config: invalid secret name %q", secName)
		}
		val := sec.Value.Reveal()
		if strings.TrimSpace(val) == "" {
			return fmt.Errorf("config: secrets.%s.value is required", secName)
		}
		if strings.ContainsRune(val, '\x00') {
			return fmt.Errorf("config: secrets.%s.value must not contain NUL bytes", secName)
		}
		if sec.Raw {
			switch {
			case !utf8.ValidString(val):
				return fmt.Errorf("config: secrets.%s.value must be valid UTF-8 for raw delivery", secName)
			case len(val) > MaxRawValueBytes:
				return fmt.Errorf("config: secrets.%s.value exceeds 64 KiB for raw delivery", secName)
			}
		}
		if len(sec.Destinations) == 0 {
			switch {
			case !sec.Raw:
				return fmt.Errorf("config: secrets.%s.destinations must not be empty unless raw is enabled", secName)
			case sec.Inject != (InjectConfig{}) || len(sec.DestinationCAs) > 0 || sec.UpstreamCA != "" || sec.Upgrade:
				return fmt.Errorf("config: secrets.%s forwarding settings require destinations", secName)
			}
			continue
		}
		destSet := make(map[string]struct{}, len(sec.Destinations))
		canonDests := make([]string, 0, len(sec.Destinations))
		for _, dest := range sec.Destinations {
			canon, err := CanonicalHTTPSOrigin(dest)
			if err != nil {
				return fmt.Errorf("config: secrets.%s.destinations: %w", secName, err)
			}
			if _, dup := destSet[canon]; dup {
				return fmt.Errorf("config: secrets.%s.destinations contains duplicate origin %q", secName, canon)
			}
			destSet[canon] = struct{}{}
			canonDests = append(canonDests, canon)
		}
		sec.Destinations = canonDests

		if len(sec.DestinationCAs) > 0 {
			canonCAs := make(map[string]string, len(sec.DestinationCAs))
			for origin, caPEM := range sec.DestinationCAs {
				canon, err := CanonicalHTTPSOrigin(origin)
				if err != nil {
					return fmt.Errorf("config: secrets.%s.destination_cas: %w", secName, err)
				}
				if _, listed := destSet[canon]; !listed {
					return fmt.Errorf("config: secrets.%s has CA for unlisted destination %q", secName, canon)
				}
				if _, dup := canonCAs[canon]; dup {
					return fmt.Errorf("config: secrets.%s has duplicate CA for destination %q", secName, canon)
				}
				if err := cfgval.ValidateCAPEM(caPEM); err != nil {
					return fmt.Errorf("config: secrets.%s CA for %q: %w", secName, canon, err)
				}
				canonCAs[canon] = caPEM
			}
			sec.DestinationCAs = canonCAs
		}
		if strings.TrimSpace(sec.UpstreamCA) != "" {
			if err := cfgval.ValidateCAPEM(sec.UpstreamCA); err != nil {
				return fmt.Errorf("config: secrets.%s.upstream_ca: %w", secName, err)
			}
		}

		if strings.TrimSpace(sec.Inject.Header) == "" {
			return fmt.Errorf("config: secrets.%s.inject.header is required", secName)
		}
		canonHeader, format, err := ParseInjectHeader(sec.Inject.Header)
		if err != nil {
			return fmt.Errorf("config: secrets.%s.inject.header: %w", secName, err)
		}
		if strings.ContainsAny(val, "\r\n") {
			return fmt.Errorf("config: secrets.%s.value must not contain CR or LF for header injection", secName)
		}
		sec.Inject.Header = canonHeader + ": " + format
		secrets[secName] = sec
	}
	return nil
}

var reSecretName = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)

var forbiddenInjectHeaders = map[string]struct{}{
	"host":              {},
	"content-length":    {},
	"transfer-encoding": {},
	"connection":        {},
	"keep-alive":        {},
	"te":                {},
	"trailer":           {},
	"upgrade":           {},
	"proxy-connection":  {},
	"range":             {},
	"if-range":          {},
}

// ParseInjectHeader parses an HTTP header injection line such as
// "Authorization: Bearer {}" or "x-api-key: {}". It returns the canonicalized
// RFC 9110 header name and the trimmed value template containing exactly one "{}".
func ParseInjectHeader(raw string) (header, format string, err error) {
	if strings.ContainsAny(raw, "\r\n\x00") {
		return "", "", errors.New("must not contain control characters")
	}
	rawName, rawVal, ok := strings.Cut(raw, ":")
	if !ok {
		return "", "", errors.New("must be an HTTP header line like \"Authorization: Bearer {}\"")
	}
	if err := validateInjectHeaderName(rawName); err != nil {
		return "", "", err
	}
	format = strings.Trim(rawVal, " \t")
	if strings.Count(format, "{}") != 1 {
		return "", "", errors.New("header value template must contain {} exactly once")
	}
	for i := 0; i < len(format); i++ {
		c := format[i]
		if (c < 0x20 && c != '\t') || c == 0x7f {
			return "", "", errors.New("header value template must not contain control characters")
		}
	}
	return textproto.CanonicalMIMEHeaderKey(rawName), format, nil
}

func validateInjectHeaderName(name string) error {
	if name == "" {
		return errors.New("header name is required")
	}
	if _, bad := forbiddenInjectHeaders[strings.ToLower(name)]; bad {
		return fmt.Errorf("header %q cannot be used for secret injection", name)
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if !isHTTPTokenByte(c) {
			return fmt.Errorf("invalid HTTP header name %q", name)
		}
	}
	return nil
}

func isHTTPTokenByte(c byte) bool {
	if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
		return true
	}
	switch c {
	case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
		return true
	}
	return false
}

// SecretSummary describes a registered tokenized secret without its value (§10b).
type SecretSummary struct {
	Name         string
	Destinations []string
	Raw          bool
}

// CredentialSummaries returns the status page credential rows of the
// registered secrets, one per secret, in map order.
func CredentialSummaries(secrets map[string]SecretConfig, loadedAt time.Time) []cfgval.CredentialSummary {
	var out []cfgval.CredentialSummary
	for secName, sec := range secrets {
		kind := "tokenized-secret"
		if sec.Raw && len(sec.Destinations) == 0 {
			kind = "raw secret"
		}
		out = append(out, cfgval.CredentialSummary{
			Name:     "secret:" + secName,
			Type:     kind,
			LoadedAt: loadedAt,
		})
	}
	return out
}

// SecretSummaries returns non-secret descriptions of registered tokenized secrets.
func SecretSummaries(secrets map[string]SecretConfig) []SecretSummary {
	out := make([]SecretSummary, 0, len(secrets))
	for name, sec := range secrets {
		dests := append([]string(nil), sec.Destinations...)
		slices.Sort(dests)
		out = append(out, SecretSummary{
			Name:         name,
			Destinations: dests,
			Raw:          sec.Raw,
		})
	}
	slices.SortFunc(out, func(a, b SecretSummary) int {
		return cmp.Compare(a.Name, b.Name)
	})
	return out
}
