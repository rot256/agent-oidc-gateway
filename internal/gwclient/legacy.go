package gwclient

import (
	"fmt"
	"io"
	"os"
	"sync"
)

// Legacy compatibility aliases kept for one release cycle and scheduled for
// removal in a later release. Keeping every legacy name in this single file
// lets a later release delete them in one place.
const (
	// BinaryName is the canonical client binary name.
	BinaryName = "bx"
	// LegacyBinaryName is the deprecated client binary alias.
	LegacyBinaryName = "gw"

	// LegacyStateDirName is the deprecated workspace directory name (.gw).
	LegacyStateDirName = ".gw"
	// LegacyStageNamePrefix is the deprecated temporary stage prefix (.gw.init.).
	LegacyStageNamePrefix = ".gw.init."

	// SecretRefPrefix is the canonical secret reference prefix (bxref:).
	SecretRefPrefix = "bxref:"
	// LegacySecretRefPrefix is the deprecated secret reference prefix (gwref:).
	LegacySecretRefPrefix = "gwref:"

	// LegacySigningKeySentinel is the deprecated Git user.signingKey sentinel.
	LegacySigningKeySentinel = "gw:gateway"

	// ForwardURLSuffix and ForwardCAFileSuffix are the companion env variable
	// suffixes injected by bx run for forwarding token references.
	ForwardURLSuffix    = "_BX_URL"
	ForwardCAFileSuffix = "_BX_CA_FILE"

	// LegacyForwardURLSuffix and LegacyForwardCAFileSuffix are the deprecated
	// companion suffixes injected alongside the canonical ones when a legacy
	// gwref: forwarding reference is used.
	LegacyForwardURLSuffix    = "_GW_URL"
	LegacyForwardCAFileSuffix = "_GW_CA_FILE"
)

// LegacyEnvVar pairs one canonical BX_* environment variable with its
// deprecated GW_* alias.
type LegacyEnvVar struct {
	Canonical string
	Legacy    string
}

// LegacyEnvVars is the complete table of deprecated GW_* environment variable
// aliases accepted when the corresponding BX_* variable is unset.
var LegacyEnvVars = []LegacyEnvVar{
	{Canonical: EnvOrigin, Legacy: "GW_ORIGIN"},
	{Canonical: EnvServerCert, Legacy: "GW_SERVER_CERT"},
	{Canonical: EnvDir, Legacy: "GW_DIR"},
	{Canonical: EnvCeilingDirs, Legacy: "GW_CEILING_DIRECTORIES"},
	{Canonical: EnvClientToken, Legacy: "GW_CLIENT_TOKEN"},
	{Canonical: EnvClientTokenFile, Legacy: "GW_CLIENT_TOKEN_FILE"},
	{Canonical: EnvProxyCAFile, Legacy: "GW_PROXY_CA_FILE"},
	{Canonical: EnvSSHHost, Legacy: "GW_SSH_HOST"},
	{Canonical: EnvKnownHostsFile, Legacy: "GW_KNOWN_HOSTS_FILE"},
	{Canonical: EnvAllowMissing, Legacy: "GW_ALLOW_MISSING"},
	{Canonical: EnvAWSTarget, Legacy: "GW_AWS_TARGET"},
	{Canonical: EnvAWSSourceIP, Legacy: "GW_AWS_SOURCE_IP"},
	{Canonical: EnvHCloudProject, Legacy: "GW_HCLOUD_PROJECT"},
	{Canonical: EnvCloudflareGrant, Legacy: "GW_CLOUDFLARE_GRANT"},
	{Canonical: EnvServiceCAFile, Legacy: "GW_CA_FILE"},
}

var legacyEnvByCanonical = func() map[string]string {
	m := make(map[string]string, len(LegacyEnvVars))
	for _, pair := range LegacyEnvVars {
		m[pair.Canonical] = pair.Legacy
	}
	return m
}()

// LegacyEnvAlias returns the deprecated GW_* name for a canonical BX_*
// variable, or ("", false) if none exists.
func LegacyEnvAlias(canonical string) (string, bool) {
	v, ok := legacyEnvByCanonical[canonical]
	return v, ok
}

// LegacyEnvList returns all deprecated GW_* variable names.
func LegacyEnvList() []string {
	out := make([]string, len(LegacyEnvVars))
	for i, pair := range LegacyEnvVars {
		out[i] = pair.Legacy
	}
	return out
}

// LegacyWarner emits each legacy deprecation warning at most once per
// invocation to a single diagnostics writer.
type LegacyWarner struct {
	mu   sync.Mutex
	w    io.Writer
	seen map[string]bool
}

// NewLegacyWarner returns a deduplicating deprecation warning writer.
func NewLegacyWarner(w io.Writer) *LegacyWarner {
	return &LegacyWarner{w: w, seen: make(map[string]bool)}
}

// WarnOnce writes msg to the underlying writer at most once for key.
func (l *LegacyWarner) WarnOnce(key, msg string) {
	if l == nil || l.w == nil {
		return
	}
	l.mu.Lock()
	if l.seen[key] {
		l.mu.Unlock()
		return
	}
	l.seen[key] = true
	w := l.w
	l.mu.Unlock()
	_, _ = fmt.Fprintln(w, msg)
}

// WarnLegacyBinary emits the deprecation warning for invoking bx via the
// legacy "gw" binary name.
func WarnLegacyBinary(w io.Writer) {
	if w == nil {
		return
	}
	fmt.Fprintf(w, "bx: warning: %q is deprecated and will be removed in a later release; use %q instead\n",
		LegacyBinaryName, BinaryName)
}

// WarnLegacyWorkspace emits a one-line warning when falling back to a legacy
// .gw workspace directory.
func WarnLegacyWorkspace(w io.Writer, path string) {
	if w == nil {
		return
	}
	fmt.Fprintf(w, "bx: warning: using legacy workspace %s; run \"bx migrate-workspace\" to move it to %s (legacy %s support will be removed in a later release)\n",
		SanitizeDisplayText(path), DefaultStateDirName, LegacyStateDirName)
}

// WarnLegacySecretRef emits a one-line warning when a legacy gwref: reference
// is used.
func WarnLegacySecretRef(w io.Writer) {
	if w == nil {
		return
	}
	fmt.Fprintf(w, "bx: warning: %q is deprecated and will be removed in a later release; use %q instead\n",
		LegacySecretRefPrefix, SecretRefPrefix)
}

// WarnLegacySigningKey emits a one-line warning when the legacy gw:gateway
// signing sentinel is used.
func WarnLegacySigningKey(w io.Writer) {
	if w == nil {
		return
	}
	fmt.Fprintf(w, "bx: warning: user.signingKey %q is deprecated and will be removed in a later release; use %q instead\n",
		LegacySigningKeySentinel, GitSigningKeySentinel)
}

const legacyWrappedSentinel = "\x00bx-legacy-env-wrapped"

// WrapLegacyEnv wraps getenv so that lookups for canonical BX_* variables fall
// back to the corresponding legacy GW_* variable when BX_* is unset (or empty),
// emitting a deduplicated deprecation warning via warner. When both BX_* and
// GW_* are set, BX_* always wins without falling back.
//
// If lookup is non-nil and reports that the canonical BX_* variable is
// explicitly set (even to ""), the legacy GW_* variable is NOT consulted so an
// explicit empty BX_* overrides an ambient GW_*.
func WrapLegacyEnv(getenv GetenvFunc, lookup func(string) (string, bool), warner *LegacyWarner) GetenvFunc {
	if getenv == nil {
		getenv = os.Getenv
	}
	if getenv(legacyWrappedSentinel) == "1" {
		return getenv
	}
	return func(key string) string {
		if key == legacyWrappedSentinel {
			return "1"
		}
		if v := getenv(key); v != "" {
			return v
		}
		if lookup != nil {
			if _, present := lookup(key); present {
				return ""
			}
		}
		legacy, ok := legacyEnvByCanonical[key]
		if !ok {
			return ""
		}
		lv := getenv(legacy)
		if lv == "" {
			return ""
		}
		if warner != nil {
			warner.WarnOnce("env:"+legacy, fmt.Sprintf(
				"bx: warning: %s is deprecated and will be removed in a later release; use %s instead",
				legacy, key,
			))
		}
		return lv
	}
}

// IsSigningKeySentinel reports whether key is either the canonical bx:bastion
// sentinel or the deprecated gw:gateway sentinel.
func IsSigningKeySentinel(key string) (sentinel bool, legacy bool) {
	switch key {
	case GitSigningKeySentinel:
		return true, false
	case LegacySigningKeySentinel:
		return true, true
	default:
		return false, false
	}
}

// CutSecretRefPrefix strips either bxref: or legacy gwref: from value.
func CutSecretRefPrefix(value string) (rest string, ok bool, legacy bool) {
	if r, found := cutPrefix(value, SecretRefPrefix); found {
		return r, true, false
	}
	if r, found := cutPrefix(value, LegacySecretRefPrefix); found {
		return r, true, true
	}
	return "", false, false
}

func cutPrefix(s, prefix string) (string, bool) {
	if len(s) >= len(prefix) && s[:len(prefix)] == prefix {
		return s[len(prefix):], true
	}
	return "", false
}

func firstNonNilWriter(ws ...io.Writer) io.Writer {
	for _, w := range ws {
		if w != nil {
			return w
		}
	}
	return nil
}

func warnLegacyWorkspaceOnce(ws *Workspace, warner *LegacyWarner, fallback io.Writer) {
	if ws == nil || !ws.LegacyStateDir {
		return
	}
	if warner != nil {
		warner.WarnOnce("ws:"+ws.Path, fmt.Sprintf(
			"bx: warning: using legacy workspace %s; run \"bx migrate-workspace\" to move it to %s (legacy %s support will be removed in a later release)",
			SanitizeDisplayText(ws.Path), DefaultStateDirName, LegacyStateDirName,
		))
		return
	}
	if fallback != nil {
		WarnLegacyWorkspace(fallback, ws.Path)
	}
}

func warnLegacySecretRefOnce(warner *LegacyWarner, fallback io.Writer) {
	if warner != nil {
		warner.WarnOnce("secretref", fmt.Sprintf(
			"bx: warning: %q is deprecated and will be removed in a later release; use %q instead",
			LegacySecretRefPrefix, SecretRefPrefix,
		))
		return
	}
	if fallback != nil {
		WarnLegacySecretRef(fallback)
	}
}
