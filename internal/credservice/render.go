package credservice

// UILogFields maps authority, grant lifecycle, revocation, derived-bearer, and
// reload/unlock audit event names allowlisted on the status page's /log to
// their safe, non-target UI attributes. Pending-request events are excluded so
// /log never acts as a pending-request discovery channel (§5.2, §10b).
var UILogFields = map[string][]string{
	"all_revoke_denied":              {"actor"},
	"all_revoked":                    {"actor", "sessions_revoked"},
	"bearer_deleted":                 {"principal_id", "bearer_id"},
	"bearer_issue_denied":            {"principal_id", "reason"},
	"bearer_issued":                  {"principal_id", "grant", "bearer_id", "expires_at"},
	"bearer_peer_mismatch":           {"principal_id", "bearer_id"},
	"bearer_reused":                  {"principal_id", "grant", "bearer_id", "expires_at"},
	"bearer_used":                    {"principal_id", "grant", "bearer_id"},
	"config_reload_failed":           {},
	"config_reloaded":                {},
	"gateway_locked":                 {},
	"gateway_logs_read":              {"principal_id", "grant"},
	"gateway_unlocked":               {},
	"grant_approved":                 {"session", "grant", "lifetime", "refresh", "max_lifetime", "deadline", "capability"},
	"grant_auto_approved":            {"session", "grant", "lifetime", "refresh", "max_lifetime", "deadline", "capability"},
	"grant_expired":                  {"session", "grant"},
	"grant_released":                 {"principal_id", "grant"},
	"grant_revoke_denied":            {"session", "grant", "actor"},
	"grant_revoked":                  {"session", "grant", "actor"},
	"grant_revoked_policy_change":    {"session", "grant", "reason"},
	"identity_authority_ended":       {"session", "principal_id", "client", "reason"},
	"identity_authority_started":     {"session", "principal_id", "client"},
	"session_revoke_denied":          {"actor"},
	"session_revoked":                {"session", "principal_id", "actor"},
	"secret_stored":                  {"principal_id"},
	"standing_access":                {"session", "grant"},
	"standing_access_denied":         {"session", "reason"},
	"standing_access_evicted":        {"session", "grant"},
	"stored_secret_delete_denied":    {"actor"},
	"stored_secret_auto_shared":      {"session", "grant", "principal_id", "actor"},
	"stored_secret_deleted":          {"principal_id", "grant"},
	"stored_secret_deleted_by_owner": {"actor"},
	"stored_secret_redeemed":         {"principal_id", "grant"},
	"stored_secret_shared":           {"session", "grant", "principal_id", "actor"},
	"unlock_failed":                  {},
}
