package gwclient

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/ghproxy"
	"github.com/rot256/agent-oidc-gateway/internal/ghproxy/wire"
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
