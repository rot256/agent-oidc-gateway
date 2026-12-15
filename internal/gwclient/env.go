// Package gwclient implements the bx agent client core: environment-only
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
	"strings"
	"syscall"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/bearer"
	"github.com/rot256/agent-oidc-gateway/internal/tlsutil"
)

const (
	BinaryName          = "bx"
	SecretRefPrefix     = "bxref:"
	ForwardURLSuffix    = "_BX_URL"
	ForwardCAFileSuffix = "_BX_CA_FILE"

	// EnvOrigin is Bxtion HTTPS origin (https://host[:port]).
	EnvOrigin = "BX_ORIGIN"
	// EnvServerCert is the absolute path to the pinned server leaf cert PEM file.
	EnvServerCert = "BX_SERVER_CERT"
	// EnvDir overrides automatic upward .bx discovery with an absolute path.
	EnvDir = "BX_DIR"
	// EnvCeilingDirs is a colon-separated list of absolute directories that stop
	// upward .bx discovery.
	EnvCeilingDirs = "BX_CEILING_DIRECTORIES"
	// EnvClientToken supplies the bootstrap gwc_ token inline (init only).
	EnvClientToken = "BX_CLIENT_TOKEN"
	// EnvClientTokenFile supplies a file containing the bootstrap gwc_ token (init only).
	EnvClientTokenFile = "BX_CLIENT_TOKEN_FILE"
	// EnvProxyCAFile optionally supplies a CA bundle for an outer HTTPS proxy.
	EnvProxyCAFile = "BX_PROXY_CA_FILE"
	// EnvSSHHost optionally selects Bxtion SSH hostname when it differs from BX_ORIGIN.
	EnvSSHHost = "BX_SSH_HOST"
	// EnvKnownHostsFile optionally pins Bxtion SSH host key file path.
	EnvKnownHostsFile = "BX_KNOWN_HOSTS_FILE"
	// EnvAllowMissing controls whether bx run can omit unavailable raw values.
	EnvAllowMissing = "BX_ALLOW_MISSING"

	maxTokenFileBytes = 4 << 10
)

// EndpointConfig holds the validated per-invocation Bxtion endpoint settings
// loaded exclusively from environment variables (never persisted, never flags).
type EndpointConfig struct {
	Origin      tlsutil.CanonicalOrigin
	ServerPins  []tlsutil.PinnedSPKI
	ProxyDialer *tlsutil.ProxyDialer
}

// GetenvFunc looks up an environment variable value.
type GetenvFunc func(string) string

func defaultGetenv(fn GetenvFunc) GetenvFunc {
	if fn == nil {
		fn = os.Getenv
	}
	return fn
}

// LoadOrigin reads and canonicalizes BX_ORIGIN from the environment without
// echoing rejected input in error messages.
func LoadOrigin(getenv GetenvFunc) (tlsutil.CanonicalOrigin, error) {
	getenv = defaultGetenv(getenv)
	raw := getenv(EnvOrigin)
	if raw == "" {
		return tlsutil.CanonicalOrigin{}, withHint(fmt.Errorf("%s is not set", EnvOrigin))
	}
	origin, err := tlsutil.CanonicalizeOrigin(raw)
	if err != nil {
		return tlsutil.CanonicalOrigin{}, withHint(fmt.Errorf("%s is invalid", EnvOrigin))
	}
	return origin, nil
}

// LoadEndpointConfig reads BX_ORIGIN, BX_SERVER_CERT, and proxy settings from
// the environment on each invocation. Server pins are never persisted.
func LoadEndpointConfig(getenv GetenvFunc) (EndpointConfig, error) {
	getenv = defaultGetenv(getenv)
	origin, err := LoadOrigin(getenv)
	if err != nil {
		return EndpointConfig{}, err
	}
	pinPath := getenv(EnvServerCert)
	if pinPath == "" {
		return EndpointConfig{}, withHint(fmt.Errorf("%s is not set", EnvServerCert))
	}
	if !filepath.IsAbs(pinPath) || filepath.Clean(pinPath) != pinPath {
		return EndpointConfig{}, withHint(fmt.Errorf("%s must be a clean absolute path", EnvServerCert))
	}
	pins, err := tlsutil.LoadPinnedServerCerts(pinPath)
	if err != nil {
		return EndpointConfig{}, safeWrap(fmt.Sprintf("invalid or unreadable %s", EnvServerCert), err)
	}

	proxyDialer, err := newProxyDialer(getenv, 0)
	if err != nil {
		return EndpointConfig{}, safeWrap("invalid proxy configuration", err)
	}
	if err := proxyDialer.ValidateTarget(origin.DialAddr()); err != nil {
		if msg, ok := proxyConfigErrorMessage(err); ok {
			return EndpointConfig{}, safeWrap(msg, err)
		}
		return EndpointConfig{}, safeWrap("invalid proxy configuration", err)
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

// ErrNoBootstrapToken reports that neither BX_CLIENT_TOKEN nor
// BX_CLIENT_TOKEN_FILE is set, so bx cannot enroll.
var ErrNoBootstrapToken = errors.New("no bootstrap token")

// LoadBootstrapToken reads the operator-provisioned gwc_ bootstrap token from
// exactly one of BX_CLIENT_TOKEN or BX_CLIENT_TOKEN_FILE. It is consulted
// only to enroll (gw init, or a command that finds no usable enrollment) and
// never echoes token material in errors.
func LoadBootstrapToken(getenv GetenvFunc) (string, error) {
	getenv = defaultGetenv(getenv)
	inline := getenv(EnvClientToken)
	filePath := getenv(EnvClientTokenFile)
	if inline != "" && filePath != "" {
		return "", safeError(fmt.Sprintf("set only one of %s or %s, not both", EnvClientToken, EnvClientTokenFile))
	}
	if inline == "" && filePath == "" {
		return "", safeSentinel(ErrNoBootstrapToken, fmt.Sprintf("; set %s or %s to enroll", EnvClientToken, EnvClientTokenFile))
	}

	var token string
	if filePath != "" {
		// Open nonblocking so a FIFO or special device cannot hang before Stat.
		fd, err := syscall.Open(filePath, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
		if err != nil {
			return "", safeWrap(fmt.Sprintf("could not open %s", EnvClientTokenFile), err)
		}
		f := os.NewFile(uintptr(fd), filePath)
		defer f.Close()
		var st syscall.Stat_t
		if err := syscall.Fstat(fd, &st); err != nil {
			return "", safeWrap(fmt.Sprintf("could not inspect %s", EnvClientTokenFile), err)
		}
		if st.Mode&syscall.S_IFMT != syscall.S_IFREG {
			return "", safeError(fmt.Sprintf("%s must be a regular file", EnvClientTokenFile))
		}
		raw, err := io.ReadAll(io.LimitReader(f, maxTokenFileBytes+1))
		if err != nil {
			return "", safeWrap(fmt.Sprintf("could not read %s", EnvClientTokenFile), err)
		}
		if len(raw) > maxTokenFileBytes {
			return "", safeError(fmt.Sprintf("%s exceeds maximum token size", EnvClientTokenFile))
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
		return "", safeError(fmt.Sprintf("bootstrap token must be %d characters with prefix %q and a canonical base64url suffix", bearer.BootstrapLength, bearer.BootstrapPrefix))
	}
	return token, nil
}

// scrubbedBootstrapEnv lists Bxtion credential variables removed from child
// environments and shell exports. GATEWAY_MCP_TOKEN can still hold a v0.1.0
// gwc_ token matching an active enrollment token_hash.
var scrubbedBootstrapEnv = []string{
	EnvClientToken,
	EnvClientTokenFile,
	"GW_CLIENT_TOKEN",
	"GW_CLIENT_TOKEN_FILE",
	"GATEWAY_MCP_TOKEN",
}

// StripBootstrapEnv returns a copy of environ with Bxtion credential variables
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
