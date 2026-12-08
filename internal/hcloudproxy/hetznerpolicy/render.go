package hetznerpolicy

// UILogFields maps Hetzner proxy audit event names allowlisted on the status
// page's /log to their safe, non-target UI attributes.
var UILogFields = map[string][]string{
	"hcloud_post_dispatch_scope_mismatch": {"session", "grant", "alert"},
	"hcloud_project_mismatch":             {"session", "grant", "status", "alert"},
	"hcloud_proxy_denied":                 {"session", "grant", "status", "reason"},
	"hcloud_proxy_panic":                  {},
	"hcloud_proxy_request":                {"session", "grant", "status"},
	"hcloud_response_secret_redacted":     {"session", "grant", "location", "alert"},
}
