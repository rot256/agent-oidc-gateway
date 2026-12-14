package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/rot256/agent-oidc-gateway/internal/gitident"
	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
)

func printControlAPIError(stderr io.Writer, prefix string, err error, isRequestSubmission bool) {
	var apiErr *gwclient.RemoteAPIError
	if errors.As(err, &apiErr) && len(apiErr.Pairs) > 0 {
		retry := ""
		if apiErr.Status == http.StatusTooManyRequests && apiErr.RetryAfter > 0 {
			retry = fmt.Sprintf(" (retry after %ds)", apiErr.RetryAfter)
		}
		if isRequestSubmission {
			fmt.Fprintf(stderr, "%s: request rejected; nothing was changed%s\n", prefix, retry)
		} else {
			fmt.Fprintf(stderr, "%s: rejected%s\n", prefix, retry)
		}
		for _, issue := range apiErr.Pairs {
			msg := gwclient.SanitizeDisplayText(issue.Message)
			if msg == "" {
				msg = "rejected by gateway"
			}
			code := sanitizeIssueCode(issue.Code)
			if code != "" {
				fmt.Fprintf(stderr, "pair[%d] (%s): %s\n", issue.Index, code, msg)
			} else {
				fmt.Fprintf(stderr, "pair[%d]: %s\n", issue.Index, msg)
			}
			if name := gwclient.SanitizeDisplayText(issue.Capability); name != "" {
				fmt.Fprintf(stderr, "  capability: %s\n", name)
			}
			if pair := gwclient.SanitizeDisplayText(issue.Pair); pair != "" {
				fmt.Fprintf(stderr, "  pair: %s\n", pair)
			}
			if sug := gwclient.SanitizeDisplayText(issue.Suggestion); sug != "" {
				fmt.Fprintf(stderr, "  suggestion: %s\n", sug)
			}
			if alt := issue.AlternativeHint(); alt != "" {
				fmt.Fprintf(stderr, "  alternative: %s\n", alt)
			}
			if usage := gwclient.SanitizeDisplayText(issue.Usage); usage != "" {
				fmt.Fprintf(stderr, "  usage: %s\n", usage)
			}
		}
		return
	}
	if errors.Is(err, context.Canceled) {
		fmt.Fprintf(stderr, "%s: interrupted\n", prefix)
		return
	}
	if apiErr != nil && apiErr.Status == http.StatusTooManyRequests && apiErr.RetryAfter > 0 {
		fmt.Fprintf(stderr, "%s: %s (retry after %ds)\n", prefix, gwclient.FormatClientError(apiErr), apiErr.RetryAfter)
		return
	}
	fmt.Fprintf(stderr, "%s: %s\n", prefix, gwclient.FormatClientError(err))
}

func sanitizeIssueCode(code string) string {
	if code == "" || len(code) > 64 {
		return ""
	}
	for _, r := range code {
		if !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_') {
			return ""
		}
	}
	return code
}

func printRequestSubmission(w io.Writer, res gwclient.RequestSubmission) {
	fmt.Fprintf(w, "status: %s\n", gwclient.SanitizeDisplayText(string(res.Status)))
	if res.RequestID != "" {
		fmt.Fprintf(w, "request_id: %s\n", gwclient.SanitizeDisplayText(res.RequestID))
	}
	if res.PendingID != "" {
		fmt.Fprintf(w, "pending_id: %s\n", gwclient.SanitizeDisplayText(res.PendingID))
	}
	if res.Status == gwclient.RequestStatePending && res.ApprovalURL != "" {
		fmt.Fprintf(w, "approval_url: %s\n", gwclient.SanitizeDisplayText(res.ApprovalURL))
	}
	if res.Status == gwclient.RequestStatePending && !res.ExpiresAt.IsZero() {
		fmt.Fprintf(w, "expires_at: %s\n", res.ExpiresAt.UTC().Format(time.RFC3339))
	}
	for _, p := range res.Pairs {
		fmt.Fprintln(w, formatPairOutcomeLine(p, res.Status))
	}
}

func printRequestView(w io.Writer, view gwclient.RequestView, includeID bool) {
	if includeID {
		fmt.Fprintf(w, "request_id: %s\n", gwclient.SanitizeDisplayText(view.RequestID))
	}
	if view.PendingID != "" {
		fmt.Fprintf(w, "pending_id: %s\n", gwclient.SanitizeDisplayText(view.PendingID))
	}
	fmt.Fprintf(w, "status: %s\n", gwclient.SanitizeDisplayText(string(view.Status)))
	if view.Status == gwclient.RequestStatePending && view.ApprovalURL != "" {
		fmt.Fprintf(w, "approval_url: %s\n", gwclient.SanitizeDisplayText(view.ApprovalURL))
	}
	if !view.CreatedAt.IsZero() {
		fmt.Fprintf(w, "created_at: %s\n", view.CreatedAt.UTC().Format(time.RFC3339))
	}
	if !view.ExpiresAt.IsZero() {
		fmt.Fprintf(w, "expires_at: %s\n", view.ExpiresAt.UTC().Format(time.RFC3339))
	}
	if view.TerminalAt != nil && !view.TerminalAt.IsZero() {
		fmt.Fprintf(w, "terminal_at: %s\n", view.TerminalAt.UTC().Format(time.RFC3339))
	}
	if view.TerminalReason != "" {
		fmt.Fprintf(w, "terminal_reason: %s\n", gwclient.SanitizeDisplayText(view.TerminalReason))
	}
	for _, p := range view.Pairs {
		fmt.Fprintln(w, formatPairOutcomeLine(p, view.Status))
	}
}

func formatPairOutcomeLine(p gwclient.RequestPairResult, reqStatus gwclient.RequestState) string {
	if p.Disposition == gwclient.DispositionStanding {
		// Standing access has no grant, so no grant terms.
		return strings.Join(appendGrantDescriptor([]string{gwclient.DispositionStanding}, p), " ")
	}
	outcome := gwclient.SanitizeDisplayText(p.Outcome)
	if outcome == "" {
		outcome = "grant"
	}
	parts := appendGrantDescriptor([]string{outcome}, p)
	if p.GrantID != "" {
		parts = append(parts, "grant_id="+gwclient.SanitizeDisplayText(p.GrantID))
	} else if reqStatus == gwclient.RequestStatePending {
		parts = append(parts, "pending")
	}
	if p.Disposition != "" {
		parts = append(parts, "disposition="+gwclient.SanitizeDisplayText(p.Disposition))
	}
	return strings.Join(appendGrantTerms(parts, p), " ")
}

func formatLiveGrantLine(g gwclient.RequestPairResult) string {
	var parts []string
	if g.GrantID != "" {
		parts = append(parts, gwclient.SanitizeDisplayText(g.GrantID))
	}
	parts = appendGrantDescriptor(parts, g)
	parts = appendGrantTerms(parts, g)
	if g.Capability != nil {
		parts = append(parts, "capability="+formatCapabilityName(g.Capability.Name, g.Capability.Target))
	}
	return strings.Join(parts, " ")
}

func appendGrantDescriptor(parts []string, grant gwclient.RequestPairResult) []string {
	parts = append(parts, gwclient.SanitizeDisplayText(grant.Permission))
	if grant.Target != "" {
		parts = append(parts, gwclient.EscapeDisplayName(grant.Target))
	}
	if grant.Scope != nil && len(*grant.Scope) > 0 {
		clean := make([]string, len(*grant.Scope))
		for i, s := range *grant.Scope {
			clean[i] = gwclient.SanitizeDisplayText(s)
		}
		parts = append(parts, "scope="+strings.Join(clean, ","))
	}
	if grant.SourceIP != "" {
		parts = append(parts, "source_ip="+gwclient.SanitizeDisplayText(grant.SourceIP))
	}
	if len(grant.SourceIPs) > 0 {
		clean := make([]string, len(grant.SourceIPs))
		for i, ip := range grant.SourceIPs {
			clean[i] = gwclient.SanitizeDisplayText(ip)
		}
		parts = append(parts, "source_ips="+strings.Join(clean, ","))
	}
	return parts
}

func appendGrantTerms(parts []string, grant gwclient.RequestPairResult) []string {
	if grant.Lifetime != "" {
		parts = append(parts, "lifetime="+gwclient.SanitizeDisplayText(grant.Lifetime))
	}
	if grant.AccessDuration != "" && grant.AccessDuration != grant.Lifetime {
		parts = append(parts, "duration="+gwclient.SanitizeDisplayText(grant.AccessDuration))
	}
	parts = append(parts, fmt.Sprintf("refresh=%t", grant.Refresh))
	if grant.MaxLifetime != "" {
		parts = append(parts, "max_lifetime="+gwclient.SanitizeDisplayText(grant.MaxLifetime))
	}
	if grant.ExpiresAt != nil && !grant.ExpiresAt.IsZero() {
		parts = append(parts, "expires_at="+grant.ExpiresAt.UTC().Format(time.RFC3339))
	}
	if grant.Deadline != nil && !grant.Deadline.IsZero() && (grant.ExpiresAt == nil || !grant.Deadline.Equal(*grant.ExpiresAt)) {
		parts = append(parts, "deadline="+grant.Deadline.UTC().Format(time.RFC3339))
	}
	if grant.MaxRedemptions > 0 {
		parts = append(parts, fmt.Sprintf("max_redemptions=%d", grant.MaxRedemptions))
	}
	if grant.RemainingRedemptions != nil {
		parts = append(parts, fmt.Sprintf("remaining_redemptions=%d", *grant.RemainingRedemptions))
	}
	if grant.RawDeliverable && grant.Permission != "token:raw" {
		parts = append(parts, "raw_deliverable=true")
	}
	return parts
}

func printOverallStatus(w io.Writer, caps gwclient.CapabilitiesResponse, reqs []gwclient.RequestView, full bool) {
	fmt.Fprintf(w, "name: %s\n", gwclient.SanitizeDisplayText(caps.Name))
	fmt.Fprintf(w, "client: %s\n", gwclient.SanitizeDisplayText(caps.Client))
	fmt.Fprintf(w, "principal_id: %s\n", gwclient.SanitizeDisplayText(caps.PrincipalID))
	if !caps.NotAfter.IsZero() {
		fmt.Fprintf(w, "not_after: %s\n", caps.NotAfter.UTC().Format(time.RFC3339))
	}
	if !caps.EnrollmentExpiresAt.IsZero() {
		fmt.Fprintf(w, "enrollment_expires_at: %s\n", caps.EnrollmentExpiresAt.UTC().Format(time.RFC3339))
	}

	printRuleSummaries(w, "standing", caps.Standing)
	if full {
		fmt.Fprintf(w, "live_grants: %d\n", len(caps.LiveGrants))
		for _, g := range caps.LiveGrants {
			fmt.Fprintf(w, "  %s\n", formatLiveGrantLine(g))
		}
		if len(caps.CapabilityAccess) > 0 {
			printAccess(w, gwclient.CapabilitiesResponse{CapabilityAccess: caps.CapabilityAccess}, true)
		}
	} else {
		printAccess(w, caps, false)
	}

	fmt.Fprintf(w, "requests: %d\n", len(reqs))
	for _, r := range reqs {
		var parts []string
		parts = append(parts,
			gwclient.SanitizeDisplayText(r.RequestID),
			gwclient.SanitizeDisplayText(string(r.Status)),
			fmt.Sprintf("pairs=%d", len(r.Pairs)),
		)
		if !r.CreatedAt.IsZero() {
			parts = append(parts, "created_at="+r.CreatedAt.UTC().Format(time.RFC3339))
		}
		if r.Status == gwclient.RequestStatePending && r.ApprovalURL != "" {
			parts = append(parts, "approval_url="+gwclient.SanitizeDisplayText(r.ApprovalURL))
		}
		if r.TerminalReason != "" {
			parts = append(parts, "terminal_reason="+gwclient.SanitizeDisplayText(r.TerminalReason))
		}
		fmt.Fprintf(w, "  %s\n", strings.Join(parts, " "))
	}
}

func printReleaseResponse(w io.Writer, res gwclient.ReleaseResponse) {
	fmt.Fprintf(w, "released_grants: %d\n", len(res.ReleasedGrantIDs))
	for _, id := range res.ReleasedGrantIDs {
		fmt.Fprintf(w, "  %s\n", gwclient.SanitizeDisplayText(id))
	}
	fmt.Fprintf(w, "remaining_grants: %d\n", len(res.Remaining))
	for _, g := range res.Remaining {
		fmt.Fprintf(w, "  %s\n", formatLiveGrantLine(g))
	}
}

func printCapabilities(w io.Writer, caps gwclient.CapabilitiesResponse) {
	fmt.Fprintf(w, "name: %s\n", gwclient.SanitizeDisplayText(caps.Name))
	fmt.Fprintf(w, "client: %s\n", gwclient.SanitizeDisplayText(caps.Client))
	printCapabilityList(w, caps.Capabilities, true)
	fmt.Fprintf(w, "principal_id: %s\n", gwclient.SanitizeDisplayText(caps.PrincipalID))
	if caps.BranchPrefix != "" {
		fmt.Fprintf(w, "branch_prefix: %s\n", gwclient.SanitizeDisplayText(caps.BranchPrefix))
	}
	if !caps.EnrolledAt.IsZero() {
		fmt.Fprintf(w, "enrolled_at: %s\n", caps.EnrolledAt.UTC().Format(time.RFC3339))
	}
	if !caps.NotBefore.IsZero() {
		fmt.Fprintf(w, "not_before: %s\n", caps.NotBefore.UTC().Format(time.RFC3339))
	}
	if !caps.NotAfter.IsZero() {
		fmt.Fprintf(w, "not_after: %s\n", caps.NotAfter.UTC().Format(time.RFC3339))
	}
	if !caps.EnrollmentExpiresAt.IsZero() {
		fmt.Fprintf(w, "enrollment_expires_at: %s\n", caps.EnrollmentExpiresAt.UTC().Format(time.RFC3339))
	}

	if caps.Agent != nil {
		if caps.Agent.HTTPSOrigin != "" {
			fmt.Fprintf(w, "https_origin: %s\n", gwclient.SanitizeDisplayText(caps.Agent.HTTPSOrigin))
		}
		if caps.Agent.SSHHost != "" {
			fmt.Fprintf(w, "ssh_host: %s\n", gwclient.SanitizeDisplayText(caps.Agent.SSHHost))
		}
		if caps.Agent.SSHPort > 0 {
			fmt.Fprintf(w, "ssh_port: %d\n", caps.Agent.SSHPort)
		}
		if caps.Agent.KnownHostsPath != "" {
			fmt.Fprintf(w, "known_hosts_path: %s\n", gwclient.SanitizeDisplayText(caps.Agent.KnownHostsPath))
		}
	}
	if caps.SSHCertificateLifetime != "" {
		fmt.Fprintf(w, "ssh_certificate_lifetime: %s\n", gwclient.SanitizeDisplayText(caps.SSHCertificateLifetime))
	}
	if caps.CommitIdentity != nil {
		fmt.Fprintf(w, "commit_identity: %s <%s>\n",
			gwclient.SanitizeDisplayText(caps.CommitIdentity.Name),
			gwclient.SanitizeDisplayText(caps.CommitIdentity.Email),
		)
	}
	if caps.SigningPublicKey != "" {
		fmt.Fprintf(w, "signing_public_key: %s\n", gwclient.SanitizeDisplayText(caps.SigningPublicKey))
		if !caps.SignCommitRefused && caps.CommitIdentity != nil && gitident.Valid(caps.CommitIdentity.Name, caps.CommitIdentity.Email) == nil {
			fmt.Fprintf(w, "git_signing_config: git config --global gpg.format ssh && git config --global user.signingKey %s\n", gwclient.GitSigningKeySentinel)
			if isSafeShellIdentity(caps.CommitIdentity.Name) && isSafeShellIdentity(caps.CommitIdentity.Email) {
				fmt.Fprintf(w, "git_signing_oneshot: gw git -c gpg.format=ssh -c user.signingKey=%s -c user.name=%s -c user.email=%s commit -S -m \"...\"\n",
					gwclient.GitSigningKeySentinel,
					shellSingleQuote(caps.CommitIdentity.Name),
					shellSingleQuote(caps.CommitIdentity.Email),
				)
			}
		}
	}
	if caps.SignCommitRefused {
		fmt.Fprintln(w, "sign_commit_refused: true")
	}
	if caps.SignTagRefused {
		fmt.Fprintln(w, "sign_tag_refused: true")
	}

	fmt.Fprintf(w, "lifetimes: %s\n", lifetimeTerms(caps.Lifetimes.Idle, caps.Lifetimes.Max))
	if len(caps.Lifetimes.Rules) > 0 {
		fmt.Fprintf(w, "rule_lifetimes: %d\n", len(caps.Lifetimes.Rules))
		for _, r := range caps.Lifetimes.Rules {
			line := gwclient.SanitizeDisplayText(r.Permission)
			if r.Target != "" {
				line += " " + gwclient.EscapeDisplayName(r.Target)
			}
			fmt.Fprintf(w, "  %s %s\n", line, lifetimeTerms(r.Idle, r.Max))
		}
	}
	if caps.GitHubScope != "" {
		fmt.Fprintf(w, "github_scope: %s\n", gwclient.SanitizeDisplayText(caps.GitHubScope))
	}

	fmt.Fprintf(w, "permissions: %d\n", len(caps.Permissions))
	for _, p := range caps.Permissions {
		fmt.Fprintf(w, "  %s\n", formatPermissionCapability(p, caps))
	}

	if len(caps.RepoPolicies) > 0 {
		fmt.Fprintf(w, "repo_policies: %d\n", len(caps.RepoPolicies))
		for _, rp := range caps.RepoPolicies {
			var parts []string
			parts = append(parts, gwclient.EscapeDisplayName(rp.Repo))
			if len(rp.AllowedBases) > 0 {
				bases := make([]string, len(rp.AllowedBases))
				for i, b := range rp.AllowedBases {
					bases[i] = gwclient.EscapeDisplayName(b)
				}
				parts = append(parts, "allowed_bases="+strings.Join(bases, ","))
			}
			fmt.Fprintf(w, "  %s\n", strings.Join(parts, " "))
		}
	}

	if len(caps.AWSTemplates) > 0 {
		fmt.Fprintf(w, "aws_templates: %d\n", len(caps.AWSTemplates))
		for _, t := range caps.AWSTemplates {
			var parts []string
			parts = append(parts, gwclient.SanitizeDisplayText(t.Name))
			parts = append(parts, fmt.Sprintf("source_ip_from_agent=%t", t.SourceIPFromAgent))
			if len(t.SourceIPs) > 0 {
				parts = append(parts, "source_ips="+gwclient.SanitizeDisplayText(strings.Join(t.SourceIPs, ",")))
			}
			if len(t.AllowedRegions) > 0 {
				parts = append(parts, "allowed_regions="+gwclient.SanitizeDisplayText(strings.Join(t.AllowedRegions, ",")))
			}
			if t.Refused {
				parts = append(parts, "refused=true")
			}
			if len(t.AllowedTargets) > 0 {
				parts = append(parts, "allowed_targets="+gwclient.SanitizeDisplayText(strings.Join(t.AllowedTargets, ",")))
			}
			if t.Description != "" {
				parts = append(parts, "- "+gwclient.SanitizeDisplayText(t.Description))
			}
			fmt.Fprintf(w, "  %s\n", strings.Join(parts, " "))
		}
	}

	if len(caps.Boxes) > 0 {
		sshHost := ""
		if caps.Agent != nil {
			sshHost = gwclient.SanitizeDisplayText(caps.Agent.SSHHost)
		}
		fmt.Fprintf(w, "boxes: %d\n", len(caps.Boxes))
		for _, b := range caps.Boxes {
			var parts []string
			boxName := gwclient.SanitizeDisplayText(b.Name)
			parts = append(parts, boxName)
			if len(b.Accounts) > 0 {
				parts = append(parts, "accounts="+gwclient.SanitizeDisplayText(strings.Join(b.Accounts, ",")))
				if sshHost != "" {
					dests := make([]string, len(b.Accounts))
					for i, acct := range b.Accounts {
						dests[i] = boxName + "+" + gwclient.SanitizeDisplayText(acct) + "@" + sshHost
					}
					parts = append(parts, "ssh="+strings.Join(dests, ","))
				}
			}
			if b.Host != "" {
				parts = append(parts, "host="+gwclient.SanitizeDisplayText(b.Host))
			}
			if b.Description != "" {
				parts = append(parts, "- "+gwclient.SanitizeDisplayText(b.Description))
			}
			fmt.Fprintf(w, "  %s\n", strings.Join(parts, " "))
		}
	}

	if len(caps.Secrets) > 0 {
		fmt.Fprintf(w, "secrets: %d\n", len(caps.Secrets))
		for _, sec := range caps.Secrets {
			var parts []string
			parts = append(parts, gwclient.SanitizeDisplayText(sec.Name))
			if sec.Raw {
				parts = append(parts, "raw=true")
			}
			if len(sec.Destinations) > 0 {
				parts = append(parts, "destinations="+gwclient.SanitizeDisplayText(strings.Join(sec.Destinations, ",")))
			}
			if sec.Upgrade {
				parts = append(parts, "upgrade=true")
			}
			if sec.Description != "" {
				parts = append(parts, "- "+gwclient.SanitizeDisplayText(sec.Description))
			}
			fmt.Fprintf(w, "  %s\n", strings.Join(parts, " "))
		}
	}

	if len(caps.HetznerProjects) > 0 {
		fmt.Fprintf(w, "hetzner_projects: %d\n", len(caps.HetznerProjects))
		for _, hp := range caps.HetznerProjects {
			var parts []string
			parts = append(parts, gwclient.SanitizeDisplayText(hp.Name))
			if len(hp.ScopeLabelKeys) > 0 {
				parts = append(parts, "scope_label_keys="+gwclient.SanitizeDisplayText(strings.Join(hp.ScopeLabelKeys, ",")))
			}
			if len(hp.AgentLabelKeys) > 0 {
				parts = append(parts, "agent_label_keys="+gwclient.SanitizeDisplayText(strings.Join(hp.AgentLabelKeys, ",")))
			}
			if len(hp.RefusedPermissions) > 0 {
				parts = append(parts, "refused="+gwclient.SanitizeDisplayText(strings.Join(hp.RefusedPermissions, ",")))
			}
			if len(hp.AllowedGrants) > 0 {
				parts = append(parts, "allowed="+gwclient.SanitizeDisplayText(strings.Join(hp.AllowedGrants, ",")))
			}
			if len(hp.Standing) > 0 {
				standing := make([]string, len(hp.Standing))
				for i, pair := range hp.Standing {
					standing[i] = gwclient.EscapeDisplayName(pair)
				}
				parts = append(parts, "standing="+strings.Join(standing, ","))
			}
			if hp.Description != "" {
				parts = append(parts, "- "+gwclient.SanitizeDisplayText(hp.Description))
			}
			fmt.Fprintf(w, "  %s\n", strings.Join(parts, " "))
		}
	}

	if caps.Cloudflare != nil {
		fmt.Fprintf(w, "cloudflare: destination=%s api_base_url=%s\n",
			gwclient.SanitizeDisplayText(caps.Cloudflare.Destination),
			gwclient.SanitizeDisplayText(caps.Cloudflare.APIBaseURL),
		)
		for _, sc := range caps.Cloudflare.Scopes {
			line := gwclient.SanitizeDisplayText(sc.Name)
			if sc.Description != "" {
				line += " - " + gwclient.SanitizeDisplayText(sc.Description)
			}
			fmt.Fprintf(w, "  %s\n", line)
		}
	}

	printRuleSummaries(w, "standing", caps.Standing)
	printRuleSummaries(w, "instant", caps.Instant)

	fmt.Fprintf(w, "live_grants: %d\n", len(caps.LiveGrants))
	for _, g := range caps.LiveGrants {
		fmt.Fprintf(w, "  %s\n", formatLiveGrantLine(g))
	}
	if len(caps.CapabilityAccess) > 0 {
		printAccess(w, gwclient.CapabilitiesResponse{CapabilityAccess: caps.CapabilityAccess}, true)
	}
}

// printRuleSummaries lists approval-free rules: "standing" rules give access
// without a request or grant; "instant" rules are granted at once by gw add.
func printRuleSummaries(w io.Writer, label string, rules []gwclient.RuleSummary) {
	if len(rules) == 0 {
		return
	}
	fmt.Fprintf(w, "%s: %d\n", label, len(rules))
	for _, r := range rules {
		line := gwclient.SanitizeDisplayText(r.Permission)
		if r.Target != "" {
			line += " " + gwclient.EscapeDisplayName(r.Target)
		}
		fmt.Fprintf(w, "  %s\n", line)
	}
}

// lifetimeTerms formats an idle timeout and maximum lifetime from gw caps:
// "idle=<d> max=<d>", or "fixed max=<d>" when grants have no idle timeout.
func lifetimeTerms(idle, max string) string {
	if idle == "" {
		return "fixed max=" + gwclient.SanitizeDisplayText(max)
	}
	return "idle=" + gwclient.SanitizeDisplayText(idle) + " max=" + gwclient.SanitizeDisplayText(max)
}

func shellSingleQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", `'\''`) + "'"
}

// isSafeShellIdentity reports whether s is valid UTF-8 free of control,
// bidirectional format, line/paragraph separator (Zl/Zp), variation selector,
// and default-ignorable runes, so it can be emitted verbatim inside single
// quotes without terminal injection, line splitting, or display-escaping
// corruption (preserving backslashes and U+00A0).
func isSafeShellIdentity(s string) bool {
	if s == "" || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) ||
			unicode.Is(unicode.Cf, r) ||
			unicode.Is(unicode.Zl, r) ||
			unicode.Is(unicode.Zp, r) ||
			unicode.Is(unicode.Variation_Selector, r) ||
			unicode.Is(unicode.Other_Default_Ignorable_Code_Point, r) {
			return false
		}
	}
	return true
}

// formatPermissionCapability renders one row under `permissions:` with a
// copyable `permission` or `permission=target` example built from caps's
// configured resources (falling back to clearly marked `<...>` placeholders
// only when nothing is configured), keeping the target grammar and description
// separate.
func formatPermissionCapability(p gwclient.PermissionCapability, caps gwclient.CapabilitiesResponse) string {
	perm := gwclient.SanitizeDisplayText(p.Permission)
	tf := gwclient.SanitizeDisplayText(p.TargetFormat)

	example, note := permissionCapabilityExample(perm, tf, caps)
	line := example
	if note != "" {
		line += " (" + note + ")"
	}
	if p.Label != "" {
		line += " — " + gwclient.SanitizeDisplayText(p.Label)
	}
	if p.Dangerous {
		line += " (Dangerous)"
	}
	if p.Description != "" {
		line += " - " + gwclient.SanitizeDisplayText(p.Description)
	}
	return line
}

func permissionCapabilityExample(perm, tf string, caps gwclient.CapabilitiesResponse) (example, note string) {
	if tf == "" {
		return perm, ""
	}
	if tf == `"" (empty)` {
		return perm, "no target"
	}
	targetNote := func() string {
		if tf == "" {
			return ""
		}
		return "target: " + tf
	}
	switch {
	case perm == "github:contents:write":
		repo := firstConfiguredGitHubRepo(caps)
		branch := "<branch>"
		if bp := gwclient.SanitizeDisplayText(caps.BranchPrefix); bp != "" && !strings.ContainsAny(bp, " \t") {
			branch = bp + "*"
		}
		return perm + "=" + repo + "@" + branch, targetNote()
	case strings.HasPrefix(perm, "github:"):
		repo := firstConfiguredGitHubRepo(caps)
		return perm + "=" + repo, targetNote()
	case perm == "token:use":
		for _, s := range caps.Secrets {
			if s.Name != "" && len(s.Destinations) > 0 && s.Destinations[0] != "" {
				return perm + "=" + gwclient.SanitizeDisplayText(s.Name) + "@" + gwclient.SanitizeDisplayText(s.Destinations[0]), targetNote()
			}
		}
		return perm + "=<secret>@https://<host>", targetNote()
	case perm == "token:raw":
		if name := firstConfiguredRawSecret(caps); name != "" {
			return perm + "=" + name, targetNote()
		}
		return perm + "=<secret>", targetNote()
	case perm == "ssh:<box>:<account>":
		for _, b := range caps.Boxes {
			if b.Name != "" && len(b.Accounts) > 0 && b.Accounts[0] != "" {
				box := gwclient.SanitizeDisplayText(b.Name)
				acct := gwclient.SanitizeDisplayText(b.Accounts[0])
				return "ssh:" + box + ":" + acct + "=" + box, "syntax: ssh:<box>:<account>=<box>"
			}
		}
		return "ssh:<box>:<account>=<box>", ""
	case perm == "hcloud:dns":
		if pair := firstConfiguredHetznerPair(perm, caps); pair != "" {
			return pair, targetNote()
		}
		if proj := firstConfiguredHetznerProjectAny(caps); proj != "" {
			return perm + "=" + proj + "/<zone>", targetNote()
		}
		return perm + "=<project>/<zone>", targetNote()
	case strings.HasPrefix(perm, "hcloud:"), strings.HasPrefix(perm, "hetzner:storage:"):
		if pair := firstConfiguredHetznerPair(perm, caps); pair != "" {
			return pair, targetNote()
		}
		if proj := firstAllowedHetznerProject(perm, caps); proj != "" {
			return perm + "=" + proj, targetNote()
		}
		return perm + "=<project>", targetNote()
	case perm == "aws:assume":
		if target := firstConfiguredAWSTarget(caps); target != "" {
			return perm + "=" + target, targetNote()
		}
		return perm + "=<template>", targetNote()
	case strings.HasPrefix(perm, "cloudflare:"):
		if target := firstCloudflareTarget(perm, caps); target != "" {
			return perm + "=" + target, targetNote()
		}
		return perm + "=<zone|account>", targetNote()
	case tf == "":
		return perm, ""
	case strings.ContainsAny(tf, " \t"):
		return perm, targetNote()
	default:
		return perm + "=" + tf, ""
	}
}

func firstConfiguredGitHubRepo(caps gwclient.CapabilitiesResponse) string {
	for _, rp := range caps.RepoPolicies {
		repo := gwclient.SanitizeDisplayText(rp.Repo)
		if repo != "" && strings.Contains(repo, "/") && !strings.ContainsAny(repo, "* \t") {
			return repo
		}
	}
	for _, rules := range [][]gwclient.RuleSummary{caps.Standing, caps.Instant} {
		for _, r := range rules {
			if !strings.HasPrefix(r.Permission, "github:") {
				continue
			}
			repo, _, _ := strings.Cut(gwclient.SanitizeDisplayText(r.Target), "@")
			if repo != "" && strings.Contains(repo, "/") && !strings.ContainsAny(repo, "* \t") {
				return repo
			}
		}
	}
	return "<owner>/<repo>"
}

func firstConfiguredHetznerPair(perm string, caps gwclient.CapabilitiesResponse) string {
	prefix := perm + "="
	for _, hp := range caps.HetznerProjects {
		for _, entry := range hp.Standing {
			if strings.HasPrefix(entry, prefix) && !strings.ContainsAny(entry, "*<> \t") {
				return gwclient.SanitizeDisplayText(entry)
			}
		}
	}
	for _, hp := range caps.HetznerProjects {
		for _, entry := range hp.AllowedGrants {
			if strings.HasPrefix(entry, prefix) && !strings.ContainsAny(entry, "*<> \t") {
				return gwclient.SanitizeDisplayText(entry)
			}
		}
	}
	return ""
}

func firstConfiguredRawSecret(caps gwclient.CapabilitiesResponse) string {
	rawSecrets := make(map[string]bool, len(caps.Secrets))
	for _, s := range caps.Secrets {
		if s.Raw && s.Name != "" {
			rawSecrets[s.Name] = true
		}
	}
	if len(rawSecrets) == 0 {
		return ""
	}
	for _, rules := range [][]gwclient.RuleSummary{caps.Standing, caps.Instant} {
		for _, r := range rules {
			if r.Permission == "token:raw" && rawSecrets[r.Target] {
				return gwclient.SanitizeDisplayText(r.Target)
			}
		}
	}
	for _, s := range caps.Secrets {
		if s.Raw && s.Name != "" {
			return gwclient.SanitizeDisplayText(s.Name)
		}
	}
	return ""
}

func firstAllowedHetznerProject(perm string, caps gwclient.CapabilitiesResponse) string {
	for _, hp := range caps.HetznerProjects {
		if hp.Name != "" && !slices.Contains(hp.RefusedPermissions, perm) {
			return gwclient.SanitizeDisplayText(hp.Name)
		}
	}
	return ""
}

func firstConfiguredHetznerProjectAny(caps gwclient.CapabilitiesResponse) string {
	for _, hp := range caps.HetznerProjects {
		if hp.Name != "" {
			return gwclient.SanitizeDisplayText(hp.Name)
		}
	}
	return ""
}

func firstConfiguredAWSTarget(caps gwclient.CapabilitiesResponse) string {
	for _, t := range caps.AWSTemplates {
		if !t.Refused && t.Name != "" {
			return gwclient.SanitizeDisplayText(t.Name)
		}
	}
	for _, t := range caps.AWSTemplates {
		for _, target := range t.AllowedTargets {
			if target != "" && !strings.ContainsAny(target, "* \t") {
				return gwclient.SanitizeDisplayText(target)
			}
		}
	}
	return ""
}

func firstCloudflareTarget(perm string, caps gwclient.CapabilitiesResponse) string {
	if target := firstRuleTarget(perm, caps); target != "" {
		return target
	}
	if caps.Cloudflare == nil {
		return ""
	}
	scope, ok := strings.CutPrefix(perm, "cloudflare:")
	if !ok {
		return ""
	}
	for _, sc := range caps.Cloudflare.Scopes {
		if sc.Name != scope {
			continue
		}
		hasZoneWildcard := false
		for _, target := range sc.AllowedTargets {
			if target == "*" {
				hasZoneWildcard = true
				continue
			}
			if target != "" && !strings.ContainsAny(target, "* \t") {
				return gwclient.SanitizeDisplayText(target)
			}
		}
		if hasZoneWildcard {
			return "<zone>"
		}
	}
	return ""
}

func firstRuleTarget(perm string, caps gwclient.CapabilitiesResponse) string {
	for _, rules := range [][]gwclient.RuleSummary{caps.Standing, caps.Instant} {
		for _, r := range rules {
			if r.Permission == perm && r.Target != "" && !strings.ContainsAny(r.Target, "* \t") {
				return gwclient.SanitizeDisplayText(r.Target)
			}
		}
	}
	return ""
}
