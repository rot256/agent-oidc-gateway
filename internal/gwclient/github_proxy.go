package gwclient

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/ghproxy"
	"github.com/rot256/agent-oidc-gateway/internal/ghproxy/wire"
)

// GitHubProxyBrowserInternalFlag is the internal bx subcommand used to wrap
// GH_BROWSER / BROWSER commands launched by native gh so browser children do
// not inherit the per-invocation proxy URL, token, or CA.
const GitHubProxyBrowserInternalFlag = "__gh-browser"

const (
	envOrigGHBrowser = "BX_INTERNAL_ORIG_GH_BROWSER"
	envOrigBrowser   = "BX_INTERNAL_ORIG_BROWSER"
	envProxyHost     = "BX_INTERNAL_PROXY_HOST"
)

type NativeGitHubProxy struct {
	*ghproxy.Invocation
	sessionErr atomic.Pointer[error]
}

// SessionError returns the error opening the Bastion session, if attempted.
func (p *NativeGitHubProxy) SessionError() error {
	if err := p.sessionErr.Load(); err != nil {
		return *err
	}
	return nil
}

// StartNativeGitHubProxy opens the enrollment on the first GitHub request.
// Native commands that never use the listener need no Bastion session.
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
		timer := time.AfterFunc(time.Until(session.generation().NotAfter), cancel)
		context.AfterFunc(ctx, func() {
			timer.Stop()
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
		return nil, errors.New("GitHub proxy requires an enrolled Bastion session")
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
		return doGatewayRequest(&client, out)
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
		{Key: "http.https://github.com/.sslCAInfo", Value: p.CAPath},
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
		"HTTPS_PROXY": p.URL, "HTTP_PROXY": p.URL, "SSL_CERT_FILE": p.CAPath, "SSL_CERT_DIR": p.Dir,
		"GH_TOKEN": p.Token,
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

// WrapGitHubProxyBrowserEnv rewrites non-empty GH_BROWSER / BROWSER variables
// in proxyEnv to run through bx's internal browser wrapper so browser children
// launched by native gh do not inherit the proxy URL, stand-in token, or CA.
func WrapGitHubProxyBrowserEnv(origEnv, proxyEnv []string, selfExe, rawProxyURL string) []string {
	if selfExe == "" {
		return proxyEnv
	}
	ghBrowser, hasGH := envLookup(origEnv, "GH_BROWSER")
	browser, hasEnv := envLookup(origEnv, "BROWSER")
	if (!hasGH || strings.TrimSpace(ghBrowser) == "") && (!hasEnv || strings.TrimSpace(browser) == "") {
		return proxyEnv
	}
	out := proxyEnv
	if u, err := url.Parse(rawProxyURL); err == nil && u.Host != "" {
		out = setEnvVar(out, envProxyHost, u.Host)
	}
	quotedSelf := shlexQuote(selfExe)
	if hasGH && strings.TrimSpace(ghBrowser) != "" {
		out = setEnvVar(out, envOrigGHBrowser, ghBrowser)
		out = setEnvVar(out, "GH_BROWSER", quotedSelf+" "+GitHubProxyBrowserInternalFlag+" gh")
	}
	if hasEnv && strings.TrimSpace(browser) != "" {
		out = setEnvVar(out, envOrigBrowser, browser)
		out = setEnvVar(out, "BROWSER", quotedSelf+" "+GitHubProxyBrowserInternalFlag+" env")
	}
	return out
}

// CleanGitHubProxyBrowserEnv strips Bastion's per-invocation GitHub proxy
// environment variables and URL-scoped git proxy config entries, restores
// GH_BROWSER / BROWSER to their original values, and returns the original
// browser command string selected by which ("gh" or "env").
func CleanGitHubProxyBrowserEnv(env []string, which string) (string, []string, bool) {
	origGH, hasGH := envLookup(env, envOrigGHBrowser)
	origEnv, hasEnv := envLookup(env, envOrigBrowser)
	proxyHost, _ := envLookup(env, envProxyHost)

	var spec string
	switch which {
	case "gh":
		if !hasGH || strings.TrimSpace(origGH) == "" {
			return "", nil, false
		}
		spec = origGH
	case "env":
		if !hasEnv || strings.TrimSpace(origEnv) == "" {
			return "", nil, false
		}
		spec = origEnv
	default:
		return "", nil, false
	}

	out := unsetEnvVars(env,
		"HTTPS_PROXY", "HTTP_PROXY", "SSL_CERT_FILE", "SSL_CERT_DIR",
		"GH_TOKEN", "GIT_HTTP_PROXY_AUTHMETHOD",
		"BX_INTERNAL_NATIVE_GH_GIT", "BX_INTERNAL_NATIVE_GH",
		envOrigGHBrowser, envOrigBrowser, envProxyHost,
	)
	out = stripProxyGitConfigEnv(out, proxyHost)
	if hasGH {
		out = setEnvVar(out, "GH_BROWSER", origGH)
	} else {
		out = unsetEnvVars(out, "GH_BROWSER")
	}
	if hasEnv {
		out = setEnvVar(out, "BROWSER", origEnv)
	} else {
		out = unsetEnvVars(out, "BROWSER")
	}
	return spec, out, true
}

func stripProxyGitConfigEnv(env []string, proxyHost string) []string {
	rawCount, hasCount := envLookup(env, "GIT_CONFIG_COUNT")
	if !hasCount {
		return env
	}
	count, err := strconv.Atoi(rawCount)
	if err != nil || count <= 0 {
		return env
	}
	helperKey := ""
	if proxyHost != "" {
		helperKey = "credential.http://" + proxyHost + ".helper"
	}
	isProxyKey := func(k string) bool {
		switch k {
		case "http.https://github.com/.proxy",
			"http.https://github.com/.proxyAuthMethod",
			"http.https://github.com/.sslCAInfo":
			return true
		}
		return helperKey != "" && k == helperKey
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
