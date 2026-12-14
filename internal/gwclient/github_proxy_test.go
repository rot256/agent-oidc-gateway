package gwclient

import (
	"strings"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/ghproxy"
)

func TestGitHubProxyEnvironmentPreservesGHSettings(t *testing.T) {
	proxy := &ghproxy.Invocation{
		URL: "http://gw:proxy-fixture@127.0.0.1:1234", Token: "dummy",
		Dir: "/invocation", CAPath: "/invocation/root.pem",
	}
	settings := []string{
		"GH_CONFIG_DIR=/config", "XDG_CONFIG_HOME=/xdg-config",
		"XDG_DATA_HOME=/data", "XDG_CACHE_HOME=/cache",
		"GH_PAGER=less", "GH_EDITOR=nano", "GIT_EDITOR=vi", "BROWSER=browser",
		"GH_PROMPT_DISABLED=0", "GH_NO_UPDATE_NOTIFIER=0", "GH_NO_EXTENSION_UPDATE_NOTIFIER=0",
	}
	env := append(append([]string(nil), settings...),
		"GH_TOKEN=caller-fixture", "https_proxy=http://localhost:9000", "NO_PROXY=github.com")
	got, err := GitHubProxyEnvironment(proxy, "gh", env)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range append(settings,
		"HTTPS_PROXY="+proxy.URL, "HTTP_PROXY="+proxy.URL,
		"SSL_CERT_FILE="+proxy.CAPath, "SSL_CERT_DIR="+proxy.Dir, "GH_TOKEN="+proxy.Token,
	) {
		key, want, _ := strings.Cut(entry, "=")
		if value, ok := lookupEnvSlice(got, key); !ok || value != want {
			t.Errorf("%s was lost or changed in the child environment", key)
		}
	}
	for _, key := range []string{"https_proxy", "NO_PROXY"} {
		if _, ok := lookupEnvSlice(got, key); ok {
			t.Errorf("%s can bypass the invocation proxy", key)
		}
	}
	if token, _ := lookupEnvSlice(env, "GH_TOKEN"); token != "caller-fixture" {
		t.Error("the caller's environment was changed")
	}
}
