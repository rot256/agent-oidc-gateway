// Package gwclient implements the gw agent client core: environment-only
// endpoint and bootstrap configuration, secure fd-relative workspace state
// discovery and validation, ML-DSA-65 enrollment with issuer-rotation
// recovery, daily on-demand certificate renewal, and content-addressed
// immutable generated configs.
package gwclient

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"unicode"
	"unicode/utf8"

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
	// EnvLegacyMCPToken is stripped from child environments alongside bootstrap vars.
	EnvLegacyMCPToken = "GATEWAY_MCP_TOKEN"

	clientTokenPrefix = "gwc_"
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

	if err := validateBootstrapToken(token); err != nil {
		return "", err
	}
	return token, nil
}

func validateBootstrapToken(token string) error {
	if token == "" {
		return errors.New("bootstrap token is empty")
	}
	if !utf8.ValidString(token) {
		return errors.New("bootstrap token is not valid UTF-8")
	}
	if !strings.HasPrefix(token, clientTokenPrefix) || len(token) <= len(clientTokenPrefix) {
		return fmt.Errorf("bootstrap token must start with %q", clientTokenPrefix)
	}
	for _, r := range token {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return errors.New("bootstrap token must not contain whitespace or control characters")
		}
	}
	return nil
}

// StripBootstrapEnv returns a copy of environ with GW_CLIENT_TOKEN,
// GW_CLIENT_TOKEN_FILE, and GATEWAY_MCP_TOKEN removed.
func StripBootstrapEnv(environ []string) []string {
	out := make([]string, 0, len(environ))
	for _, kv := range environ {
		k, _, _ := strings.Cut(kv, "=")
		switch k {
		case EnvClientToken, EnvClientTokenFile, EnvLegacyMCPToken:
			continue
		default:
			out = append(out, kv)
		}
	}
	return out
}

var (
	gwTokenPattern    = regexp.MustCompile(`gw[cdhst]_[A-Za-z0-9_-]{4,}`)
	pemPrivKeyPattern = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
)

// ScrubSecrets redacts gateway bearer tokens, PEM private keys, and any
// explicitly supplied secret values from diagnostic text.
func ScrubSecrets(s string, knownSecrets ...string) string {
	for _, secret := range knownSecrets {
		if secret != "" {
			s = strings.ReplaceAll(s, secret, "[REDACTED]")
		}
	}
	s = pemPrivKeyPattern.ReplaceAllString(s, "[REDACTED PRIVATE KEY]")
	s = gwTokenPattern.ReplaceAllString(s, "[REDACTED]")
	return s
}
