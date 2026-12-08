package cloudflare

// UILogFields maps Cloudflare token lifecycle and mismatch audit event names
// allowlisted on the status page's /log to their safe, non-target UI
// attributes; background retry and orphan-sweep diagnostics are omitted.
var UILogFields = map[string][]string{
	"cloudflare_disabled":                    {},
	"cloudflare_egress_unrestricted":         {},
	"cloudflare_resource_mismatch":           {"session", "principal_id", "grant", "bearer_id", "alert"},
	"cloudflare_token_condition_unconfirmed": {"grant"},
	"cloudflare_token_delete_abandoned":      {"grant", "reason"},
	"cloudflare_token_deleted":               {"grant", "reason"},
	"cloudflare_token_extended":              {"grant", "expires_on"},
	"cloudflare_token_mint_failed":           {"grant"},
	"cloudflare_token_minted":                {"grant", "expires_on"},
}
