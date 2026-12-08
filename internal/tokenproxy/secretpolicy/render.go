package secretpolicy

// UILogFields maps secret delivery and forwarding proxy audit event names
// allowlisted on the status page's /log to their safe, non-secret UI
// attributes; low-level upgrade/stream lifecycle events are not shown.
var UILogFields = map[string][]string{
	"raw_redeemed":                   {"principal_id", "grant"},
	"token_destination_mismatch":     {"session", "grant", "status", "alert"},
	"token_proxy_denied":             {"session", "grant", "status", "reason"},
	"token_proxy_panic":              {},
	"token_proxy_request":            {"session", "grant", "status"},
	"token_response_secret_redacted": {"session", "grant", "location", "alert"},
}
