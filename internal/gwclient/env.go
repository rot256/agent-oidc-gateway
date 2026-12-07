// Package gwclient implements the gw agent client core: environment-only
// endpoint and bootstrap configuration, secure fd-relative workspace state
// discovery and validation, ML-DSA-65 enrollment with issuer-rotation
// recovery, daily on-demand certificate renewal, and content-addressed
// immutable generated configs.
package gwclient

import (
	"cmp"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/bearer"
	"github.com/rot256/agent-oidc-gateway/internal/logscrub"
	"github.com/rot256/agent-oidc-gateway/internal/tlsutil"
)

const (
	// EnvOrigin is the gateway HTTPS origin (https://host[:port]).
	EnvOrigin = "GW_ORIGIN"
	// EnvServerCert is the absolute path to the pinned server leaf cert PEM file.
	EnvServerCert = "GW_SERVER_CERT"
	// EnvDir overrides automatic upward .gw discovery with an absolute path.
	EnvDir = "GW_DIR"
	// EnvCeilingDirs is a colon-separated list of absolute directories that stop
	// upward .gw discovery.
	EnvCeilingDirs = "GW_CEILING_DIRECTORIES"
	// EnvClientToken supplies the bootstrap gwc_ token inline (init only).
	EnvClientToken = "GW_CLIENT_TOKEN"
	// EnvClientTokenFile supplies a file containing the bootstrap gwc_ token (init only).
	EnvClientTokenFile = "GW_CLIENT_TOKEN_FILE"
	// EnvProxyCAFile optionally supplies a CA bundle for an outer HTTPS proxy.
	EnvProxyCAFile = "GW_PROXY_CA_FILE"
	// EnvGit optionally specifies an operator-controlled absolute path to git.
	EnvGit = "GW_GIT"
	// EnvSSHHost optionally selects the gateway SSH hostname when it differs from GW_ORIGIN.
	EnvSSHHost = "GW_SSH_HOST"
	// EnvKnownHostsFile optionally pins the gateway SSH host key file path.
	EnvKnownHostsFile = "GW_KNOWN_HOSTS_FILE"
	// EnvAllowMissing controls whether gw run can omit unavailable raw values.
	EnvAllowMissing = "GW_ALLOW_MISSING"

	maxTokenFileBytes = 4 << 10
)

// EndpointConfig holds the validated per-invocation gateway endpoint settings
// loaded exclusively from environment variables (never persisted, never flags).
type EndpointConfig struct {
	Origin      tlsutil.CanonicalOrigin
	ServerPins  []tlsutil.PinnedSPKI
	ProxyDialer *tlsutil.ProxyDialer
}

// GetenvFunc looks up an environment variable value.
type GetenvFunc func(string) string

func defaultGetenv(fn GetenvFunc) GetenvFunc {
	if fn != nil {
		return fn
	}
	return os.Getenv
}

// LoadOrigin reads and canonicalizes GW_ORIGIN from the environment without
// echoing rejected input in error messages.
func LoadOrigin(getenv GetenvFunc) (tlsutil.CanonicalOrigin, error) {
	getenv = defaultGetenv(getenv)
	raw := getenv(EnvOrigin)
	if raw == "" {
		return tlsutil.CanonicalOrigin{}, fmt.Errorf("%s is not set", EnvOrigin)
	}
	origin, err := tlsutil.CanonicalizeOrigin(raw)
	if err != nil {
		return tlsutil.CanonicalOrigin{}, fmt.Errorf("%s is invalid: %w", EnvOrigin, err)
	}
	return origin, nil
}

// LoadEndpointConfig reads GW_ORIGIN, GW_SERVER_CERT, and proxy settings from
// the environment on each invocation. Server pins are never persisted.
func LoadEndpointConfig(getenv GetenvFunc) (EndpointConfig, error) {
	getenv = defaultGetenv(getenv)
	origin, err := LoadOrigin(getenv)
	if err != nil {
		return EndpointConfig{}, err
	}
	pinPath := getenv(EnvServerCert)
	if pinPath == "" {
		return EndpointConfig{}, fmt.Errorf("%s is not set", EnvServerCert)
	}
	if !filepath.IsAbs(pinPath) || filepath.Clean(pinPath) != pinPath {
		return EndpointConfig{}, fmt.Errorf("%s must be a clean absolute path", EnvServerCert)
	}
	pins, err := tlsutil.LoadPinnedServerCerts(pinPath)
	if err != nil {
		return EndpointConfig{}, fmt.Errorf("load %s: %w", EnvServerCert, err)
	}

	proxyDialer, err := newProxyDialer(getenv, 0)
	if err != nil {
		return EndpointConfig{}, fmt.Errorf("configure proxy: %w", err)
	}
	return EndpointConfig{
		Origin:      origin,
		ServerPins:  pins,
		ProxyDialer: proxyDialer,
	}, nil
}

func newProxyDialer(getenv GetenvFunc, dialTimeout time.Duration) (*tlsutil.ProxyDialer, error) {
	getenv = defaultGetenv(getenv)
	httpsProxy := getenv("HTTPS_PROXY")
	if httpsProxy == "" {
		httpsProxy = getenv("https_proxy")
	}
	noProxy := getenv("NO_PROXY")
	if noProxy == "" {
		noProxy = getenv("no_proxy")
	}
	return tlsutil.NewProxyDialer(tlsutil.ProxyConfig{
		HTTPSProxy:  httpsProxy,
		NOProxy:     noProxy,
		ProxyCAFile: getenv(EnvProxyCAFile),
		DialTimeout: dialTimeout,
	})
}

// LoadBootstrapToken reads the operator-provisioned gwc_ bootstrap token from
// exactly one of GW_CLIENT_TOKEN or GW_CLIENT_TOKEN_FILE. It is consulted only
// by gw init and never echoes token material in errors.
func LoadBootstrapToken(getenv GetenvFunc) (string, error) {
	getenv = defaultGetenv(getenv)
	inline := getenv(EnvClientToken)
	filePath := getenv(EnvClientTokenFile)
	if inline != "" && filePath != "" {
		return "", fmt.Errorf("set only one of %s or %s, not both", EnvClientToken, EnvClientTokenFile)
	}
	if inline == "" && filePath == "" {
		return "", fmt.Errorf("set %s or %s to enroll", EnvClientToken, EnvClientTokenFile)
	}

	var token string
	if filePath != "" {
		// Open nonblocking so a FIFO or special device cannot hang before Stat.
		fd, err := syscall.Open(filePath, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
		if err != nil {
			return "", fmt.Errorf("open %s: %w", EnvClientTokenFile, err)
		}
		f := os.NewFile(uintptr(fd), filePath)
		defer f.Close()
		var st syscall.Stat_t
		if err := syscall.Fstat(fd, &st); err != nil {
			return "", fmt.Errorf("stat %s: %w", EnvClientTokenFile, err)
		}
		if st.Mode&syscall.S_IFMT != syscall.S_IFREG {
			return "", fmt.Errorf("%s must be a regular file", EnvClientTokenFile)
		}
		raw, err := io.ReadAll(io.LimitReader(f, maxTokenFileBytes+1))
		if err != nil {
			return "", fmt.Errorf("read %s: %w", EnvClientTokenFile, err)
		}
		if len(raw) > maxTokenFileBytes {
			return "", fmt.Errorf("%s exceeds maximum token size", EnvClientTokenFile)
		}
		// Strip a single trailing line ending when read from a file.
		s := string(raw)
		if strings.HasSuffix(s, "\r\n") {
			s = strings.TrimSuffix(s, "\r\n")
		} else {
			s = strings.TrimSuffix(s, "\n")
		}
		token = s
	} else {
		token = inline
	}

	if !bearer.ValidBootstrap(token) {
		return "", fmt.Errorf("bootstrap token must be %d characters with prefix %q and a canonical base64url suffix", bearer.BootstrapLength, bearer.BootstrapPrefix)
	}
	return token, nil
}

// scrubbedBootstrapEnv lists gateway credential variables removed from child
// environments and shell exports. GATEWAY_MCP_TOKEN can still hold a v0.1.0
// gwc_ token matching an active enrollment token_hash.
var scrubbedBootstrapEnv = []string{
	EnvClientToken,
	EnvClientTokenFile,
	"GATEWAY_MCP_TOKEN",
}

// StripBootstrapEnv returns a copy of environ with gateway credential variables
// removed.
func StripBootstrapEnv(environ []string) []string {
	out := make([]string, 0, len(environ))
	for _, kv := range environ {
		k, _, _ := strings.Cut(kv, "=")
		skip := false
		for _, name := range scrubbedBootstrapEnv {
			if k == name {
				skip = true
				break
			}
		}
		if skip {
			continue
		}
		out = append(out, kv)
	}
	return out
}

const (
	credWrapPattern     = `(?:\r?\n[ \t]{0,8})?`
	credBase64Alphabet  = `[A-Za-z0-9_-]`
	credNonSpacePattern = `[^\s\p{Z}\p{Cc}]`
)

func compileWrappedBearerPattern(prefix string, length int) *regexp.Regexp {
	stem := strings.TrimSuffix(prefix, "_")
	p := strings.Join(strings.Split(stem, ""), credWrapPattern)
	p += credWrapPattern + `(?:_|%5[fF])` + credWrapPattern
	p += `(?:` + credBase64Alphabet + credWrapPattern + `){` + strconv.Itoa(length-len(prefix)-1) + `}`
	p += credBase64Alphabet + credNonSpacePattern + `*`
	return regexp.MustCompile(p)
}

var (
	// Full-length wire bearers (47-char gwc_/gwd_ and 64-char gwh_) are
	// matched anywhere in text, including across line wraps or embedded
	// substrings.
	wrappedGatewayPatterns = []*regexp.Regexp{
		compileWrappedBearerPattern(bearer.BootstrapPrefix, bearer.BootstrapLength),
		compileWrappedBearerPattern(bearer.ForwardPrefix, bearer.ForwardLength),
		compileWrappedBearerPattern(bearer.HetznerPrefix, bearer.HetznerLength),
	}
	// Shorter or punctuation-bearing credential forms require a token boundary
	// (start of string or a non-alphanumeric, non-underscore character) before
	// the prefix so ordinary words like "boroughs_east" are never mangled.
	prefixedCredPattern = regexp.MustCompile(
		`(^|[^A-Za-z0-9_])(?:(?:(?:gw[cdhst]|cfat|gh[pousr]|github_pat)(?:_|%5[fF])|AGE-SECRET-KEY-)` + credNonSpacePattern + `+` +
			`|(?:AKIA|ASIA)[0-9A-Z]{16}` + credNonSpacePattern + `*)`,
	)
)

type secretSpan struct {
	start int
	end   int
	isPEM bool
}

// ScrubSecrets redacts gateway bearer tokens (both fixed-length wrapped wire
// forms and token-bounded prefixed credentials), upstream secret formats, PEM
// private keys, and any explicitly supplied secret values from display and
// diagnostic text.
//
// Private-key detection uses the shared logscrub.FindPrivateKeyStart scanner on
// the original string before any lossy replacement and redacts from the first
// private-key BEGIN header to the end of the field. Non-PEM credential spans
// are detected across the original string and its control/format/escape-stripped
// projections and redacted in a single union pass.
func ScrubSecrets(s string, knownSecrets ...string) string {
	return applySecretSpans(s, collectSecretSpans(s, knownSecrets))
}

func collectSecretSpans(s string, knownSecrets []string) []secretSpan {
	if s == "" {
		return nil
	}
	var allSpans []secretSpan
	if pemStart := logscrub.FindPrivateKeyStart(s); pemStart >= 0 {
		allSpans = []secretSpan{{start: pemStart, end: len(s), isPEM: true}}
	}
	allSpans = mergeOrderedSpans(allSpans, findNonPEMSecretSpans(s, knownSecrets))
	if logscrub.HasObfuscatingRunes(s) {
		noCtrl, start1, end1 := logscrub.StripObfuscatingMapped(s, false, false)
		allSpans = mergeOrderedSpans(allSpans, mapProjectedSpans(findNonPEMSecretSpans(noCtrl, knownSecrets), start1, end1))

		noFmt, fmtStart, fmtEnd := logscrub.StripObfuscatingMapped(s, true, false)
		noEsc, escStart, escEnd := logscrub.StripObfuscatingMapped(noFmt, false, true)
		escNonPEM := mapProjectedSpans(findNonPEMSecretSpans(noEsc, knownSecrets), escStart, escEnd)
		allSpans = mergeOrderedSpans(allSpans, mapProjectedSpans(escNonPEM, fmtStart, fmtEnd))
	}
	return allSpans
}

func applySecretSpans(s string, allSpans []secretSpan) string {
	if s == "" || len(allSpans) == 0 {
		return s
	}
	filtered := make([]secretSpan, 0, len(allSpans))
	for _, sp := range allSpans {
		if sp.start < 0 {
			sp.start = 0
		}
		if sp.end > len(s) {
			sp.end = len(s)
		}
		if sp.start < sp.end {
			filtered = append(filtered, sp)
		}
	}
	if len(filtered) == 0 {
		return s
	}
	slices.SortFunc(filtered, func(a, b secretSpan) int {
		if a.start != b.start {
			return cmp.Compare(a.start, b.start)
		}
		return cmp.Compare(b.end, a.end)
	})

	merged := filtered[:0]
	for _, sp := range filtered {
		if len(merged) == 0 || sp.start >= merged[len(merged)-1].end {
			merged = append(merged, sp)
			continue
		}
		last := &merged[len(merged)-1]
		if sp.end > last.end {
			last.end = sp.end
		}
		if sp.isPEM {
			last.isPEM = true
		}
	}
	if len(merged) == 0 {
		return s
	}

	var out strings.Builder
	out.Grow(len(s))
	prev := 0
	for _, sp := range merged {
		out.WriteString(s[prev:sp.start])
		if sp.isPEM {
			out.WriteString("[REDACTED PRIVATE KEY]")
		} else {
			out.WriteString("[REDACTED]")
		}
		prev = sp.end
	}
	out.WriteString(s[prev:])
	return out.String()
}

func findNonPEMSecretSpans(text string, knownSecrets []string) []secretSpan {
	if text == "" {
		return nil
	}
	var spans []secretSpan
	for _, secret := range knownSecrets {
		if secret == "" || len(secret) > len(text) {
			continue
		}
		var sSpans []secretSpan
		for pos := 0; pos <= len(text)-len(secret); {
			idx := strings.Index(text[pos:], secret)
			if idx < 0 {
				break
			}
			start := pos + idx
			end := start + len(secret)
			sSpans = append(sSpans, secretSpan{start: start, end: end})
			pos = start + 1
		}
		spans = mergeOrderedSpans(spans, sSpans)
	}
	for _, re := range wrappedGatewayPatterns {
		matches := re.FindAllStringIndex(text, -1)
		if len(matches) == 0 {
			continue
		}
		reSpans := make([]secretSpan, len(matches))
		for i, m := range matches {
			reSpans[i] = secretSpan{start: m[0], end: m[1]}
		}
		spans = mergeOrderedSpans(spans, reSpans)
	}
	var prefSpans []secretSpan
	for _, m := range prefixedCredPattern.FindAllStringSubmatchIndex(text, -1) {
		if len(m) >= 4 && m[3] >= 0 && m[3] < m[1] {
			end := m[1]
			if strings.HasSuffix(text[m[3]:end], "[REDACTED") && strings.HasPrefix(text[end:], " PRIVATE KEY]") && end-len("[REDACTED") > m[3] {
				end -= len("[REDACTED")
			}
			prefSpans = append(prefSpans, secretSpan{start: m[3], end: end})
		}
	}
	return mergeOrderedSpans(spans, prefSpans)
}

func mergeOrderedSpans(a, b []secretSpan) []secretSpan {
	if len(a) == 0 {
		return b
	}
	if len(b) == 0 {
		return a
	}
	out := make([]secretSpan, 0, len(a)+len(b))
	i, j := 0, 0
	for i < len(a) && j < len(b) {
		if a[i].start < b[j].start || (a[i].start == b[j].start && a[i].end >= b[j].end) {
			out = append(out, a[i])
			i++
		} else {
			out = append(out, b[j])
			j++
		}
	}
	out = append(out, a[i:]...)
	out = append(out, b[j:]...)
	return out
}

func mapProjectedSpans(spans []secretSpan, origStart, origEnd []int) []secretSpan {
	if len(spans) == 0 {
		return nil
	}
	out := make([]secretSpan, 0, len(spans))
	for _, sp := range spans {
		if sp.start < 0 || sp.end <= sp.start || sp.end > len(origEnd) {
			continue
		}
		out = append(out, secretSpan{
			start: origStart[sp.start],
			end:   origEnd[sp.end-1],
			isPEM: sp.isPEM,
		})
	}
	return out
}
