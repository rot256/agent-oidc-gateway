package gwclient

import (
	"context"
	"errors"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/ghproxy"
	"github.com/rot256/agent-oidc-gateway/internal/ghproxy/wire"
)

// StartNativeGitHubProxy opens the enrollment on the first GitHub request.
// Native commands that never use the listener need no gateway session.
func StartNativeGitHubProxy(ctx context.Context, opts SessionOptions) (*ghproxy.Invocation, error) {
	ctx, cancel := context.WithCancel(ctx)
	open := sync.OnceValues(func() (ghproxy.Relay, error) {
		session, err := OpenGatewaySession(ctx, opts)
		if err != nil {
			return nil, err
		}
		relay := session.githubRelay()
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
	return p, nil
}

func (s *GatewaySession) StartGitHubProxy(ctx context.Context) (*ghproxy.Invocation, error) {
	gen := s.generation()
	if gen == nil {
		return nil, errors.New("GitHub proxy requires an enrolled gateway session")
	}
	return ghproxy.Start(ctx, gen.NotAfter, s.githubRelay())
}

func (s *GatewaySession) githubRelay() ghproxy.Relay {
	// Keep the pinned enrollment transport and let the invocation context
	// bound streaming calls independently of the control client's timeout.
	client := *s.HTTPClient
	client.Timeout = 0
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
		out.ContentLength = inner.ContentLength
		return doGatewayRequest(&client, out)
	}
}

// GitHubProxyEnvironment leaves Git's destination selection to Git. Both
// tools' HTTPS Git requests use URL-scoped config with proxy credentials
// supplied only in the proxy URL.
func GitHubProxyEnvironment(p *ghproxy.Invocation, program string, env []string) ([]string, error) {
	out, err := AppendGitConfigEnv(env, []GitConfigEntry{
		{Key: "http.https://github.com/.proxy", Value: p.URL},
		{Key: "http.https://github.com/.sslCAInfo", Value: p.CAPath},
	})
	if err != nil || program != "gh" {
		return out, err
	}
	out = unsetEnvVars(out, "https_proxy", "http_proxy", "all_proxy", "no_proxy", "NO_PROXY", "ALL_PROXY",
		"GITHUB_TOKEN", "GH_ENTERPRISE_TOKEN", "GITHUB_ENTERPRISE_TOKEN")
	for key, val := range map[string]string{
		"HTTPS_PROXY": p.URL, "HTTP_PROXY": p.URL, "SSL_CERT_FILE": p.CAPath, "SSL_CERT_DIR": p.Dir,
		"GH_CONFIG_DIR": p.Dir, "XDG_DATA_HOME": p.Dir, "XDG_CACHE_HOME": p.Dir,
		"GH_TOKEN":              p.Token,
		"GH_NO_UPDATE_NOTIFIER": "1", "GH_NO_EXTENSION_UPDATE_NOTIFIER": "1", "GH_PROMPT_DISABLED": "1",
		"GH_PAGER": "cat", "GH_EDITOR": "false", "GIT_EDITOR": "false", "BROWSER": "false",
	} {
		out = setEnvVar(out, key, val)
	}
	return out, nil
}
