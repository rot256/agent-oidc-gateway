package gwclient

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"

	"github.com/rot256/agent-oidc-gateway/internal/ghproxy"
	"github.com/rot256/agent-oidc-gateway/internal/ghproxy/wire"
)

var (
	ErrGitHubProxyGrant   = errors.New("missing GitHub token grant. Run gw add github:token")
	ErrGitHubProxyCommand = errors.New("this command is not available through the GitHub proxy")
)

func (s *GatewaySession) StartGitHubProxy(ctx context.Context) (*ghproxy.Invocation, error) {
	gen := s.generation()
	if gen == nil {
		return nil, errors.New("GitHub proxy requires an enrolled gateway session")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.Endpoint.Origin.Canonical+wire.CheckRoute, nil)
	if err != nil {
		return nil, err
	}
	resp, err := s.doRequest(s.HTTPClient, req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusNoContent {
		_, err := readBoundedGatewayResponse(resp, 8192)
		_ = resp.Body.Close()
		var remote *RemoteAPIError
		if errors.As(err, &remote) && remote.Code == "grant_missing" {
			return nil, ErrGitHubProxyGrant
		}
		return nil, err
	}
	_ = resp.Body.Close()

	// Retain the already pinned enrollment transport for the invocation.
	// Streaming calls use its context instead of the control client's whole
	// request timeout. The listener ends when this enrollment leaf expires.
	client := *s.HTTPClient
	client.Timeout = 0
	return ghproxy.Start(ctx, gen.NotAfter, func(ctx context.Context, host string, inner *http.Request) (*http.Response, error) {
		var body io.Reader
		if inner.ContentLength != 0 {
			body = inner.Body
		}
		out, err := http.NewRequestWithContext(ctx, http.MethodPost, s.Endpoint.Origin.Canonical+wire.Route, body)
		if err != nil {
			return nil, err
		}
		wire.CopyHeaders(out.Header, inner.Header)
		out.Header.Set(wire.HostHeader, host)
		out.Header.Set(wire.MethodHeader, inner.Method)
		out.Header.Set(wire.TargetHeader, inner.URL.RequestURI())
		out.ContentLength = inner.ContentLength
		return doGatewayRequest(&client, out)
	})
}

// GitHubProxyEnvironment is scoped to the supervised native process. The
// native CLI gets a fresh config and stand-in; Git's process-local settings
// provide its HTTPS transport helper with the same proxy and trust bundle.
func GitHubProxyEnvironment(p *ghproxy.Invocation, env []string) ([]string, error) {
	out := unsetEnvVars(env, "https_proxy", "http_proxy", "all_proxy", "no_proxy", "NO_PROXY", "ALL_PROXY",
		"GH_REPO", "GITHUB_TOKEN", "GH_ENTERPRISE_TOKEN", "GITHUB_ENTERPRISE_TOKEN",
		"GIT_SSL_NO_VERIFY", "GIT_EXEC_PATH", "GIT_CONFIG_PARAMETERS", "GIT_PROXY_COMMAND")
	for key, val := range map[string]string{
		"HTTPS_PROXY": p.URL, "HTTP_PROXY": p.URL, "SSL_CERT_FILE": p.CAPath, "SSL_CERT_DIR": p.Dir,
		"GIT_SSL_CAINFO": p.CAPath, "GH_CONFIG_DIR": p.Dir, "GH_HOST": wire.GitHost, "GH_TOKEN": p.Token,
		"GH_NO_UPDATE_NOTIFIER": "1", "GH_NO_EXTENSION_UPDATE_NOTIFIER": "1", "GH_PROMPT_DISABLED": "1",
		"GH_PAGER": "cat", "GH_EDITOR": "false", "GIT_EDITOR": "false", "BROWSER": "false",
		"GIT_TERMINAL_PROMPT": "0", "GIT_ASKPASS": "false", "GIT_ALLOW_PROTOCOL": "https",
		"GIT_CONFIG_GLOBAL": os.DevNull, "GIT_CONFIG_NOSYSTEM": "1",
	} {
		out = setEnvVar(out, key, val)
	}
	return AppendGitConfigEnv(out, []GitConfigEntry{
		{Key: "http.proxy", Value: p.URL},
		{Key: "http.https://github.com/.extraHeader", Value: "Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte("x-access-token:"+p.Token))},
		{Key: "http.sslVerify", Value: "true"},
		{Key: "credential.helper", Value: ""},
		{Key: "core.hooksPath", Value: p.Dir},
		{Key: "core.fsmonitor", Value: "false"},
	})
}

// ValidateGitHubProxyCommand keeps arbitrary extension and helper dispatch
// outside the invocation that holds the proxy handle.
func ValidateGitHubProxyCommand(binary string, args []string) error {
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		return ErrGitHubProxyCommand
	}
	switch binary {
	case "gh":
		switch args[0] {
		case "api", "repo", "issue", "pr", "run", "release", "workflow", "label", "search", "project":
			return nil
		}
	case "git":
		switch args[0] {
		case "clone", "fetch", "ls-remote", "push":
			return nil
		}
	}
	return fmt.Errorf("%w for %s", ErrGitHubProxyCommand, binary)
}
