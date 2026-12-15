package gwclient

import "strings"

func (w HCloudWiring) settings() []string {
	settings := []string{"HCLOUD_CONFIG=/dev/null"}
	if w.cloudEndpoint != "" {
		settings = append(settings,
			"HCLOUD_TOKEN="+w.token.Reveal(),
			"HCLOUD_ENDPOINT="+w.cloudEndpoint,
			"HETZNER_ENDPOINT="+w.storageEndpoint,
		)
	}
	if w.caFile != "" {
		settings = append(settings, "SSL_CERT_FILE="+w.caFile)
	}
	return settings
}

// Environ isolates the native hcloud CLI from inherited contexts, credentials
// and API endpoints, keeping its noncredential flags and environment settings.
func (w HCloudWiring) Environ(parent []string) []string {
	return w.environ(parent, true)
}

func (w HCloudWiring) environ(parent []string, isolateHome bool) []string {
	child := make([]string, 0, len(parent)+6)
	for _, pair := range StripBootstrapEnv(parent) {
		name, _, _ := strings.Cut(pair, "=")
		if (isolateHome && (name == "HOME" || name == "XDG_CONFIG_HOME")) ||
			(name == "SSL_CERT_FILE" && w.caFile != "") ||
			strings.HasPrefix(name, "HCLOUD_") || strings.HasPrefix(name, "HETZNER_") {
			continue
		}
		child = append(child, pair)
	}
	// An empty config that also discards native config writes. Set it
	// explicitly because hcloud can resolve its default home via os/user.
	if isolateHome {
		child = append(child, "HOME="+isolatedOfflineHome, "XDG_CONFIG_HOME="+isolatedOfflineHome)
	}
	return append(child, w.settings()...)
}
