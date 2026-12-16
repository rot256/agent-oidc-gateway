package auditlog

import (
	"fmt"
	"log/slog"
)

// DenialCode identifies a Baxter-defined reason for refusing or aborting an
// operation in structured audit logs.
//
// A DenialCode exists only as one of the values defined below: the type has no
// exported constructor and string literals do not convert to it, so every
// denial site names a registered code from this file.
type DenialCode struct{ name string }

// String returns the snake_case audit value ("" for the zero DenialCode).
func (c DenialCode) String() string { return c.name }

// IsZero reports whether c is the empty, unset denial code.
func (c DenialCode) IsZero() bool { return c.name == "" }

// LogValue emits the denial code as a plain string in slog records.
func (c DenialCode) LogValue() slog.Value { return slog.StringValue(c.name) }

// MarshalText encodes the denial code as its audit string.
func (c DenialCode) MarshalText() ([]byte, error) {
	if c.name == "" {
		return nil, fmt.Errorf("auditlog: empty denial code")
	}
	return []byte(c.name), nil
}

var denialRegistry []DenialCode

func defineDenial(name string) DenialCode {
	c := DenialCode{name}
	denialRegistry = append(denialRegistry, c)
	return c
}

// AllDenialCodes returns every registered denial code in definition order.
func AllDenialCodes() []string {
	out := make([]string, len(denialRegistry))
	for i, c := range denialRegistry {
		out[i] = c.name
	}
	return out
}

// Registered denial codes, sorted by audit string.
var (
	DenialAccessCheckFailed         = defineDenial("access_check_failed")
	DenialAccessDenied              = defineDenial("access_denied")
	DenialBaseChanged               = defineDenial("base_changed")
	DenialBaseNotAllowed            = defineDenial("base_not_allowed")
	DenialBodyReadError             = defineDenial("body_read_error")
	DenialBodyTooLarge              = defineDenial("body_too_large")
	DenialBranchPrefixMismatch      = defineDenial("branch_prefix_mismatch")
	DenialCloudflareLookup          = defineDenial("cloudflare_lookup")
	DenialCloudflareScope           = defineDenial("cloudflare_scope")
	DenialCommitIdentityMismatch    = defineDenial("commit_identity_mismatch")
	DenialConfigChanged             = defineDenial("config_changed")
	DenialConfirmUseDenied          = defineDenial("confirm_use_denied")
	DenialCredentialDenied          = defineDenial("credential_denied")
	DenialCredentialUnavailable     = defineDenial("credential_unavailable")
	DenialCrossResourceDenied       = defineDenial("cross_resource_denied")
	DenialDangerousNotGranted       = defineDenial("dangerous_not_granted")
	DenialDeleteDenied              = defineDenial("delete_denied")
	DenialDestinationMismatch       = defineDenial("destination_mismatch")
	DenialDisallowedRef             = defineDenial("disallowed_ref")
	DenialDNSNotGranted             = defineDenial("dns_not_granted")
	DenialDNSRecordDenied           = defineDenial("dns_record_denied")
	DenialDNSRRTypeDenied           = defineDenial("dns_rrtype_denied")
	DenialDNSZoneDenied             = defineDenial("dns_zone_denied")
	DenialForwardBodyRejected       = defineDenial("forward_body_rejected")
	DenialFullDuplexUnavailable     = defineDenial("full_duplex_unavailable")
	DenialGrantEnded                = defineDenial("grant_ended")
	DenialGrantMissing              = defineDenial("grant_missing")
	DenialGrantRevoked              = defineDenial("grant_revoked")
	DenialHijackFailed              = defineDenial("hijack_failed")
	DenialIncompleteReportStatus    = defineDenial("incomplete_report_status")
	DenialInterrupted               = defineDenial("interrupted")
	DenialInvalidBody               = defineDenial("invalid_body")
	DenialInvalidCertificate        = defineDenial("invalid_certificate")
	DenialInvalidCommand            = defineDenial("invalid_command")
	DenialInvalidCommit             = defineDenial("invalid_commit")
	DenialInvalidDNSRecord          = defineDenial("invalid_dns_record")
	DenialInvalidDNSZone            = defineDenial("invalid_dns_zone")
	DenialInvalidGitProtocol        = defineDenial("invalid_git_protocol")
	DenialInvalidInjectFormat       = defineDenial("invalid_inject_format")
	DenialInvalidJSON               = defineDenial("invalid_json")
	DenialInvalidPath               = defineDenial("invalid_path")
	DenialInvalidQuery              = defineDenial("invalid_query")
	DenialInvalidRequest            = defineDenial("invalid_request")
	DenialInvalidTag                = defineDenial("invalid_tag")
	DenialInvalidToken              = defineDenial("invalid_token")
	DenialInvalidUpgrade            = defineDenial("invalid_upgrade")
	DenialInvalidUpstreamCA         = defineDenial("invalid_upstream_ca")
	DenialInvalidUpstreamUpgrade    = defineDenial("invalid_upstream_upgrade")
	DenialInvalidUpstreamURL        = defineDenial("invalid_upstream_url")
	DenialInvalidUsername           = defineDenial("invalid_username")
	DenialInvalidZoneResponse       = defineDenial("invalid_zone_response")
	DenialLabelConflict             = defineDenial("label_conflict")
	DenialLabelImmutable            = defineDenial("label_immutable")
	DenialLabelMismatch             = defineDenial("label_mismatch")
	DenialLabelScopeUnsupported     = defineDenial("label_scope_unsupported")
	DenialLabelSelectorUnproven     = defineDenial("label_selector_unproven")
	DenialLFSUnsupported            = defineDenial("lfs_unsupported")
	DenialLimitReached              = defineDenial("limit_reached")
	DenialMalformedRefUpdates       = defineDenial("malformed_ref_updates")
	DenialMalformedReportStatus     = defineDenial("malformed_report_status")
	DenialMethodNotAllowed          = defineDenial("method_not_allowed")
	DenialMissingBody               = defineDenial("missing_body")
	DenialMissingToken              = defineDenial("missing_token")
	DenialMultipleTokens            = defineDenial("multiple_tokens")
	DenialOther                     = defineDenial("other")
	DenialPayloadTooLarge           = defineDenial("payload_too_large")
	DenialPreflightFetchFailed      = defineDenial("preflight_fetch_failed")
	DenialPreflightInvalidLabels    = defineDenial("preflight_invalid_labels")
	DenialPreflightInvalidResource  = defineDenial("preflight_invalid_resource")
	DenialPrivateAddress            = defineDenial("private_address")
	DenialProjectMismatch           = defineDenial("project_mismatch")
	DenialPushCommandListTooLarge   = defineDenial("push_command_list_too_large")
	DenialRateLimited               = defineDenial("rate_limited")
	DenialReadNotGranted            = defineDenial("read_not_granted")
	DenialRefRejected               = defineDenial("ref_rejected")
	DenialRefusedOperation          = defineDenial("refused_operation")
	DenialRepoLookupFailed          = defineDenial("repo_lookup_failed")
	DenialRepoNotFound              = defineDenial("repo_not_found")
	DenialRepositoryIdentityChanged = defineDenial("repository_identity_changed")
	DenialRepositoryMoved           = defineDenial("repository_moved")
	DenialResourceNotInScope        = defineDenial("resource_not_in_scope")
	DenialResponseTooLarge          = defineDenial("response_too_large")
	DenialScopeLabelDenied          = defineDenial("scope_label_denied")
	DenialSessionNotLive            = defineDenial("session_not_live")
	DenialShuttingDown              = defineDenial("shutting_down")
	DenialSidebandError             = defineDenial("sideband_error")
	DenialSigningFailed             = defineDenial("signing_failed")
	DenialSigningNotConfigured      = defineDenial("signing_not_configured")
	DenialStatus                    = defineDenial("status")
	DenialTagDenied                 = defineDenial("tag_denied")
	DenialTagIdentityMismatch       = defineDenial("tag_identity_mismatch")
	DenialTagUpdateDenied           = defineDenial("tag_update_denied")
	DenialTargetIsPullRequest       = defineDenial("target_is_pull_request")
	DenialTLSPeerRequired           = defineDenial("tls_peer_required")
	DenialTokenMisplaced            = defineDenial("token_misplaced")
	DenialTransport                 = defineDenial("transport")
	DenialUnclassifiedAction        = defineDenial("unclassified_action")
	DenialUnclassifiedBodySchema    = defineDenial("unclassified_body_schema")
	DenialUnclassifiedRoute         = defineDenial("unclassified_route")
	DenialUnexpectedBody            = defineDenial("unexpected_body")
	DenialUnexpectedUpgrade         = defineDenial("unexpected_upgrade")
	DenialUnknownBodyField          = defineDenial("unknown_body_field")
	DenialUnknownBoxOrAccount       = defineDenial("unknown_box_or_account")
	DenialUnknownRoute              = defineDenial("unknown_route")
	DenialUnpackFailed              = defineDenial("unpack_failed")
	DenialUnsupportedPushSection    = defineDenial("unsupported_push_section")
	DenialUpgradeNotAllowed         = defineDenial("upgrade_not_allowed")
	DenialUpgradeRequiresHTTP1      = defineDenial("upgrade_requires_http1")
	DenialUpgradeWithBody           = defineDenial("upgrade_with_body")
	DenialUpstreamConnectFailed     = defineDenial("upstream_connect_failed")
	DenialUpstreamError             = defineDenial("upstream_error")
	DenialUpstreamForbidden         = defineDenial("upstream_forbidden")
	DenialUpstreamRateLimited       = defineDenial("upstream_rate_limited")
	DenialVSwitchDangerous          = defineDenial("vswitch_dangerous")
	DenialWriteNotGranted           = defineDenial("write_not_granted")
)
