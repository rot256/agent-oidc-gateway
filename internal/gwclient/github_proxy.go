package gwclient

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/ghproxy"
	"github.com/rot256/agent-oidc-gateway/internal/ghproxy/wire"
	"github.com/rot256/agent-oidc-gateway/internal/localproxy"
	"go.yaml.in/yaml/v3"
)

// GitHubProxyBrowserInternalFlag is the internal bx subcommand used to wrap
// GH_BROWSER / BROWSER commands launched by native gh so browser children do
// not inherit the per-invocation proxy URL, token, or CA.
const GitHubProxyBrowserInternalFlag = "__gh-browser"

const (
	envOrigSaved     = "BX_INTERNAL_ORIG_SAVED"
	envOrigGHBrowser = "BX_INTERNAL_ORIG_GH_BROWSER"
	envOrigBrowser   = "BX_INTERNAL_ORIG_BROWSER"
	envProxyHost     = "BX_INTERNAL_PROXY_HOST"
)

type savedBrowserEnvVar struct {
	orig  string
	saved string
}

var browserRestoreVars = []savedBrowserEnvVar{
	{orig: "GH_BROWSER", saved: envOrigGHBrowser},
	{orig: "BROWSER", saved: envOrigBrowser},
	{orig: "HTTPS_PROXY", saved: "BX_INTERNAL_ORIG_HTTPS_PROXY"},
	{orig: "HTTP_PROXY", saved: "BX_INTERNAL_ORIG_HTTP_PROXY"},
	{orig: "https_proxy", saved: "BX_INTERNAL_ORIG_LOWER_HTTPS_PROXY"},
	{orig: "http_proxy", saved: "BX_INTERNAL_ORIG_LOWER_HTTP_PROXY"},
	{orig: "ALL_PROXY", saved: "BX_INTERNAL_ORIG_ALL_PROXY"},
	{orig: "all_proxy", saved: "BX_INTERNAL_ORIG_LOWER_ALL_PROXY"},
	{orig: "NO_PROXY", saved: "BX_INTERNAL_ORIG_NO_PROXY"},
	{orig: "no_proxy", saved: "BX_INTERNAL_ORIG_LOWER_NO_PROXY"},
	{orig: "SSL_CERT_FILE", saved: "BX_INTERNAL_ORIG_SSL_CERT_FILE"},
	{orig: "SSL_CERT_DIR", saved: "BX_INTERNAL_ORIG_SSL_CERT_DIR"},
	{orig: "GIT_HTTP_PROXY_AUTHMETHOD", saved: "BX_INTERNAL_ORIG_GIT_HTTP_PROXY_AUTHMETHOD"},
}

type NativeGitHubProxy struct {
	*ghproxy.Invocation
	sessionErr atomic.Pointer[error]
}

// SessionError returns the error opening the Baxter session, if attempted.
func (p *NativeGitHubProxy) SessionError() error {
	if err := p.sessionErr.Load(); err != nil {
		return *err
	}
	return nil
}

// StartNativeGitHubProxy opens the enrollment on the first GitHub request.
// Native commands that never use the listener need no Baxter session.
func StartNativeGitHubProxy(ctx context.Context, opts SessionOptions, scopedReads bool) (*NativeGitHubProxy, error) {
	opts.Mode = CallModeWrapper
	ctx, cancel := context.WithCancel(ctx)
	proxy := &NativeGitHubProxy{}
	open := sync.OnceValues(func() (ghproxy.Relay, error) {
		session, err := OpenGatewaySession(ctx, opts)
		if err != nil {
			proxy.sessionErr.Store(&err)
			return nil, err
		}
		relay := session.githubRelay(scopedReads)
		// An active command follows rotations up to the local proxy's
		// own deadline. A standalone session has only its initial leaf.
		if session.rotation == nil {
			timer := time.AfterFunc(time.Until(session.generation().NotAfter), cancel)
			context.AfterFunc(ctx, func() { timer.Stop() })
		}
		context.AfterFunc(ctx, func() {
			_ = session.Close()
		})
		return relay, nil
	})
	p, err := ghproxy.Start(ctx, time.Now().Add(24*time.Hour), func(ctx context.Context, host string, inner *http.Request) (*http.Response, error) {
		relay, err := open()
		if err != nil {
			return nil, err
		}
		return relay(ctx, host, inner)
	})
	if err != nil {
		cancel()
		return nil, err
	}
	context.AfterFunc(p.Context(), cancel)
	proxy.Invocation = p
	return proxy, nil
}

func (s *GatewaySession) StartGitHubProxy(ctx context.Context, scopedReads bool) (*ghproxy.Invocation, error) {
	gen := s.generation()
	if gen == nil {
		return nil, errors.New("GitHub proxy requires an enrolled Baxter session")
	}
	return ghproxy.Start(ctx, gen.NotAfter, s.githubRelay(scopedReads))
}

func (s *GatewaySession) githubRelay(scopedReads bool) ghproxy.Relay {
	// Keep the pinned enrollment transport and let the invocation context
	// bound streaming calls independently of the control client's timeout.
	client := *s.HTTPClient
	client.Timeout = 0
	client.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	origin := s.Endpoint.Origin.Canonical
	// gh sends only an opaque ID on the mutation following a repository query.
	// Keep the most recent lookup per invocation. Baxter rechecks the ID.
	var graphTarget atomic.Pointer[string]
	return func(ctx context.Context, host string, inner *http.Request) (*http.Response, error) {
		var body io.Reader
		if inner.ContentLength != 0 {
			body = inner.Body
		}
		out, err := http.NewRequestWithContext(ctx, http.MethodPost, origin+wire.Route, body)
		if err != nil {
			return nil, err
		}
		wire.CopyHeaders(out.Header, inner.Header)
		out.Header.Set(wire.HostHeader, host)
		out.Header.Set(wire.MethodHeader, inner.Method)
		out.Header.Set(wire.TargetHeader, inner.URL.RequestURI())
		if scopedReads {
			out.Header.Set(wire.ModeHeader, wire.ScopedReads)
		}
		out.ContentLength = inner.ContentLength
		graph := scopedReads && host == wire.APIHost && inner.URL.Path == "/graphql"
		if graph {
			if hint := graphTarget.Load(); hint != nil {
				out.Header.Set(wire.GraphTargetHeader, *hint)
			}
		}
		resp, err := doGatewayRequest(&client, out)
		if graph && err == nil && resp.StatusCode == http.StatusOK {
			if hint := resp.Header.Get(wire.GraphTargetHeader); hint != "" {
				graphTarget.Store(&hint)
			}
		}
		return resp, err
	}
}

// GitHubProxyEnvironment leaves Git's destination selection to Git. Both
// tools' HTTPS Git requests use URL-scoped config with proxy credentials
// supplied only in the proxy URL.
func GitHubProxyEnvironment(p *ghproxy.Invocation, program string, env []string) ([]string, error) {
	proxyURL, err := url.Parse(p.URL)
	if err != nil || proxyURL.Scheme != "http" || proxyURL.Host == "" {
		return nil, errors.New("invalid loopback GitHub proxy URL")
	}
	out, err := AppendGitConfigEnv(env, []GitConfigEntry{
		{Key: "http.https://github.com/.proxy", Value: p.URL},
		{Key: "http.https://github.com/.proxyAuthMethod", Value: "basic"},
		{Key: "http.https://github.com/.sslCAInfo", Value: localproxy.ChildCAPath},
		// Avoid delivering the short-lived proxy password to Git's
		// configured credential helpers, including persistent stores.
		{Key: "credential.http://" + proxyURL.Host + ".helper", Value: ""},
	})
	if err != nil {
		return nil, err
	}
	out = setEnvVar(out, "GIT_HTTP_PROXY_AUTHMETHOD", "basic")
	if program != "gh" {
		return out, nil
	}
	// Override only routing, trust and gh's GitHub.com token. The caller
	// owns the configuration and files used by native gh commands.
	out = unsetEnvVars(out, "https_proxy", "http_proxy", "all_proxy", "no_proxy", "NO_PROXY", "ALL_PROXY")
	for key, val := range map[string]string{
		"HTTPS_PROXY": p.URL, "HTTP_PROXY": p.URL, "SSL_CERT_FILE": localproxy.ChildCAPath, "SSL_CERT_DIR": os.DevNull,
		"GH_TOKEN": ghproxy.PlaceholderToken,
	} {
		out = setEnvVar(out, key, val)
	}
	return out, nil
}

func envLookup(env []string, key string) (string, bool) {
	prefix := key + "="
	val := ""
	found := false
	for _, kv := range env {
		if after, ok := strings.CutPrefix(kv, prefix); ok {
			val = after
			found = true
		}
	}
	return val, found
}

func shlexQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func appendProxyHost(existing, host string) string {
	if host == "" {
		return existing
	}
	if existing == "" {
		return host
	}
	parts := strings.Split(existing, ",")
	if slices.Contains(parts, host) {
		return existing
	}
	return existing + "," + host
}

// WrapGitHubProxyBrowserEnv rewrites GH_BROWSER (always) and non-empty BROWSER
// in proxyEnv to run through bx's internal browser wrapper so browser children
// launched by native gh — whether from GH_BROWSER, gh's browser config, BROWSER,
// or the platform default — do not inherit the proxy URL, stand-in token, or CA.
// The caller's original browser, proxy, and TLS environment variables are saved
// once and preserved across nested bx run gh invocations.
func WrapGitHubProxyBrowserEnv(origEnv, proxyEnv []string, selfExe, rawProxyURL string) []string {
	if selfExe == "" {
		return proxyEnv
	}
	out := proxyEnv
	if u, err := url.Parse(rawProxyURL); err == nil && u.Host != "" {
		existing, _ := envLookup(origEnv, envProxyHost)
		out = setEnvVar(out, envProxyHost, appendProxyHost(existing, u.Host))
	}
	if _, alreadySaved := envLookup(origEnv, envOrigSaved); !alreadySaved {
		out = setEnvVar(out, envOrigSaved, "1")
		for _, v := range browserRestoreVars {
			if val, ok := envLookup(origEnv, v.orig); ok {
				out = setEnvVar(out, v.saved, val)
			} else {
				out = unsetEnvVars(out, v.saved)
			}
		}
	}
	quotedSelf := shlexQuote(selfExe)
	out = setEnvVar(out, "GH_BROWSER", quotedSelf+" "+GitHubProxyBrowserInternalFlag+" gh")
	if origBrowser, hasBrowser := envLookup(out, envOrigBrowser); hasBrowser && strings.TrimSpace(origBrowser) != "" {
		out = setEnvVar(out, "BROWSER", quotedSelf+" "+GitHubProxyBrowserInternalFlag+" env")
	}
	return out
}

// CleanGitHubProxyBrowserEnv strips Baxter's per-invocation GitHub proxy
// environment variables and URL-scoped git proxy config entries, restores the
// caller's saved browser, proxy, and TLS environment variables, and resolves
// the browser command selected by which ("gh" or "env"). For "gh", resolution
// follows gh's precedence: saved GH_BROWSER, gh config.yml browser, saved
// BROWSER, then the platform default launcher.
func CleanGitHubProxyBrowserEnv(env []string, which string) (string, []string, bool) {
	if which != "gh" && which != "env" {
		return "", nil, false
	}
	savedValues := make(map[string]string, len(browserRestoreVars))
	for _, v := range browserRestoreVars {
		if val, ok := envLookup(env, v.saved); ok {
			savedValues[v.orig] = val
		}
	}
	proxyHosts, _ := envLookup(env, envProxyHost)

	unsetKeys := make([]string, 0, len(browserRestoreVars)*2+6)
	unsetKeys = append(unsetKeys,
		"GH_TOKEN",
		"BX_INTERNAL_NATIVE_GH_GIT", "BX_INTERNAL_NATIVE_GH",
		envOrigSaved, envProxyHost,
	)
	for _, v := range browserRestoreVars {
		unsetKeys = append(unsetKeys, v.orig, v.saved)
	}
	out := unsetEnvVars(env, unsetKeys...)
	out = stripProxyGitConfigEnv(out, proxyHosts)
	for _, v := range browserRestoreVars {
		if val, ok := savedValues[v.orig]; ok {
			out = setEnvVar(out, v.orig, val)
		}
	}

	origGH := savedValues["GH_BROWSER"]
	origBrowser := savedValues["BROWSER"]

	switch which {
	case "gh":
		if strings.TrimSpace(origGH) != "" {
			return origGH, out, true
		}
		if cfgBrowser := ghConfigBrowser(out); cfgBrowser != "" {
			return cfgBrowser, out, true
		}
		if strings.TrimSpace(origBrowser) != "" {
			return origBrowser, out, true
		}
		return defaultPlatformBrowser(out), out, true
	case "env":
		if strings.TrimSpace(origBrowser) == "" {
			return "", nil, false
		}
		return origBrowser, out, true
	default:
		return "", nil, false
	}
}

func ghConfigBrowser(env []string) string {
	var dir string
	if v, ok := envLookup(env, "GH_CONFIG_DIR"); ok && v != "" {
		dir = v
	} else if v, ok := envLookup(env, "XDG_CONFIG_HOME"); ok && v != "" {
		dir = filepath.Join(v, "gh")
	} else if v, ok := envLookup(env, "HOME"); ok && v != "" {
		dir = filepath.Join(v, ".config", "gh")
	}
	if dir == "" {
		return ""
	}
	data, err := os.ReadFile(filepath.Join(dir, "config.yml"))
	if err != nil {
		return ""
	}
	var cfg struct {
		Browser string `yaml:"browser"`
	}
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return ""
	}
	return strings.TrimSpace(cfg.Browser)
}

func defaultPlatformBrowser(env []string) string {
	pathEnv, hasPath := envLookup(env, "PATH")
	if !hasPath {
		pathEnv = "/bin:/usr/bin"
	}
	for _, name := range []string{"xdg-open", "x-www-browser", "www-browser", "wslview"} {
		if executableInPath(name, pathEnv) {
			return name
		}
	}
	return "xdg-open"
}

func executableInPath(name, pathEnv string) bool {
	for dir := range strings.SplitSeq(pathEnv, ":") {
		if dir == "" {
			dir = "."
		}
		info, err := os.Stat(filepath.Join(dir, name))
		if err == nil && info.Mode().IsRegular() && info.Mode()&0o111 != 0 {
			return true
		}
	}
	return false
}

func stripProxyGitConfigEnv(env []string, proxyHosts string) []string {
	rawCount, hasCount := envLookup(env, "GIT_CONFIG_COUNT")
	if !hasCount {
		return env
	}
	count, err := strconv.Atoi(rawCount)
	if err != nil || count <= 0 {
		return env
	}
	helperKeys := make(map[string]struct{})
	for host := range strings.SplitSeq(proxyHosts, ",") {
		host = strings.TrimSpace(host)
		if host != "" {
			helperKeys["credential.http://"+host+".helper"] = struct{}{}
		}
	}
	isProxyKey := func(k string) bool {
		switch k {
		case "http.https://github.com/.proxy",
			"http.https://github.com/.proxyAuthMethod",
			"http.https://github.com/.sslCAInfo":
			return true
		}
		_, ok := helperKeys[k]
		return ok
	}
	var kept []GitConfigEntry
	for i := range count {
		k, okK := envLookup(env, fmt.Sprintf("GIT_CONFIG_KEY_%d", i))
		v, _ := envLookup(env, fmt.Sprintf("GIT_CONFIG_VALUE_%d", i))
		if !okK || isProxyKey(k) {
			continue
		}
		kept = append(kept, GitConfigEntry{Key: k, Value: v})
	}
	// Remove all existing GIT_CONFIG_* entries and re-emit only the kept ones.
	filtered := make([]string, 0, len(env))
	for _, kv := range env {
		name, _, _ := strings.Cut(kv, "=")
		if name == "GIT_CONFIG_COUNT" || strings.HasPrefix(name, "GIT_CONFIG_KEY_") || strings.HasPrefix(name, "GIT_CONFIG_VALUE_") {
			continue
		}
		filtered = append(filtered, kv)
	}
	if len(kept) == 0 {
		return filtered
	}
	rebuilt, err := AppendGitConfigEnv(filtered, kept)
	if err != nil {
		return filtered
	}
	return rebuilt
}

// SplitBrowserCommand splits a GH_BROWSER / BROWSER command specification
// using POSIX shell quoting rules (matching gh's shlex.Split).
func SplitBrowserCommand(spec string) ([]string, error) {
	var args []string
	var cur strings.Builder
	inToken := false
	inSingle := false
	inDouble := false
	escaped := false

	for i := 0; i < len(spec); i++ {
		c := spec[i]
		if escaped {
			cur.WriteByte(c)
			inToken = true
			escaped = false
			continue
		}
		if inSingle {
			if c == '\'' {
				inSingle = false
			} else {
				cur.WriteByte(c)
			}
			inToken = true
			continue
		}
		if inDouble {
			switch c {
			case '"':
				inDouble = false
			case '\\':
				escaped = true
			default:
				cur.WriteByte(c)
			}
			inToken = true
			continue
		}
		switch c {
		case ' ', '\t', '\n', '\r':
			if inToken {
				args = append(args, cur.String())
				cur.Reset()
				inToken = false
			}
		case '\'':
			inSingle = true
			inToken = true
		case '"':
			inDouble = true
			inToken = true
		case '\\':
			escaped = true
			inToken = true
		default:
			cur.WriteByte(c)
			inToken = true
		}
	}
	if escaped || inSingle || inDouble {
		return nil, errors.New("unterminated quote in browser command")
	}
	if inToken {
		args = append(args, cur.String())
	}
	if len(args) == 0 {
		return nil, errors.New("empty browser command")
	}
	return args, nil
}
