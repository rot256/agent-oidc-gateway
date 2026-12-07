// Package gwclient implements the gw agent client core: environment-only
// endpoint and bootstrap configuration, secure fd-relative workspace state
// discovery and validation, ML-DSA-65 enrollment with issuer-rotation
// recovery, daily on-demand certificate renewal, and content-addressed
// immutable generated configs.
package gwclient

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"

	"github.com/rot256/agent-oidc-gateway/internal/bearer"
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

	httpsProxy := getenv("HTTPS_PROXY")
	if httpsProxy == "" {
		httpsProxy = getenv("https_proxy")
	}
	noProxy := getenv("NO_PROXY")
	if noProxy == "" {
		noProxy = getenv("no_proxy")
	}
	proxyDialer, err := tlsutil.NewProxyDialer(tlsutil.ProxyConfig{
		HTTPSProxy:  httpsProxy,
		NOProxy:     noProxy,
		ProxyCAFile: getenv(EnvProxyCAFile),
	})
	if err != nil {
		return EndpointConfig{}, fmt.Errorf("configure proxy: %w", err)
	}
	return EndpointConfig{
		Origin:      origin,
		ServerPins:  pins,
		ProxyDialer: proxyDialer,
	}, nil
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
	pemPrivKeyPattern         = regexp.MustCompile(`(?s)-----BEGIN (?:[A-Z0-9-]+ )*PRIVATE KEY-----.*?-----END (?:[A-Z0-9-]+ )*PRIVATE KEY-----`)
	pemUnclosedPrivKeyPattern = regexp.MustCompile(`-----BEGIN (?:[A-Z0-9-]+ )*PRIVATE KEY-----[^\r\n]*`)
)

// ScrubSecrets redacts gateway bearer tokens (both fixed-length wrapped wire
// forms and token-bounded prefixed credentials), upstream secret formats, PEM
// private keys, and any explicitly supplied secret values from display and
// diagnostic text.
func ScrubSecrets(s string, knownSecrets ...string) string {
	for _, secret := range knownSecrets {
		if secret != "" {
			s = strings.ReplaceAll(s, secret, "[REDACTED]")
		}
	}
	s = pemPrivKeyPattern.ReplaceAllString(s, "[REDACTED PRIVATE KEY]")
	s = pemUnclosedPrivKeyPattern.ReplaceAllString(s, "[REDACTED PRIVATE KEY]")
	for _, re := range wrappedGatewayPatterns {
		s = re.ReplaceAllString(s, "[REDACTED]")
	}
	s = prefixedCredPattern.ReplaceAllString(s, "${1}[REDACTED]")
	return s
}
