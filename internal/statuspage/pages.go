package statuspage

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/auditlog/logpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/cloudflare"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/grants/grantval"
	"github.com/rot256/agent-oidc-gateway/internal/requestid"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
)

const (
	messageForbidden       = "Your account cannot view this page."
	messageNotFound        = "This page could not be found."
	messageMethod          = "This action is unavailable from this page."
	messageUnavailable     = "Bastion could not complete the request. Try again."
	messageFormExpired     = "Form expired. Go back, reload the page, and try again."
	messageInvalidForm     = "The form could not be read. Reload the page and try again."
	approvalTargetError    = "This request contains a target that cannot be displayed safely, so it cannot be approved."
	approvalDetailsMissing = "Request details are temporarily unavailable. Reload the page to try again."
	approvalTermsChanged   = "Approval terms changed while you were reviewing. Check the updated items below before approving."
)

type pageData struct {
	Title           string
	Instance        string
	Actor           string
	Principal       string
	CSRFToken       string
	CanViewSessions bool
	Navigation      string
	Script          string
}

type errorViewData struct {
	pageData
	Message string
}

func (h *Handler) authPage(w http.ResponseWriter, r *http.Request, sess *uiSession, title string) (pageData, bool) {
	tok, ok := h.pageCSRFToken(w, r, sess)
	if !ok {
		return pageData{}, false
	}
	return h.signedInPage(r, sess, title, tok), true
}

func (h *Handler) signedInPage(r *http.Request, sess *uiSession, title, token string) pageData {
	return pageData{
		Title: title, Actor: sess.actorLabel(), Principal: sess.sub, CSRFToken: token,
		CanViewSessions: !h.svc.IsLocked() && h.svc.CanViewSessions(sess.sub, sess.groups),
	}
}

// actorLabel is the name shown as "Signed in as": the provider's display
// name when it sent one, otherwise the principal.
func (s *uiSession) actorLabel() string {
	if s.display != "" {
		return s.display
	}
	return s.sub
}

func (h *Handler) renderFormExpired(w http.ResponseWriter, r *http.Request, sess *uiSession) {
	h.renderErrorWithTitle(w, r, sess, http.StatusForbidden, "Form Expired", messageFormExpired)
}

func (h *Handler) renderError(w http.ResponseWriter, r *http.Request, sess *uiSession, status int, message string) {
	title := "Action Unavailable"
	switch status {
	case http.StatusForbidden:
		title = "Access Denied"
	case http.StatusUnauthorized:
		title = "Sign In Required"
	case http.StatusNotFound:
		title = "Page Not Found"
	}
	h.renderErrorWithTitle(w, r, sess, status, title, message)
}

func (h *Handler) renderErrorWithTitle(w http.ResponseWriter, r *http.Request, sess *uiSession, status int, title, message string) {
	page := pageData{Title: title}
	if sess != nil {
		tok, err := h.issueSessionCSRFToken(sess, true)
		if errors.Is(err, errSessionGone) {
			h.rejectUnauthenticated(w, r)
			return
		}
		if err == nil {
			page = h.signedInPage(r, sess, title, tok)
		}
	}

	renderPage(w, status, h.errorTmpl, errorViewData{pageData: page, Message: message})
}

func renderPage(w http.ResponseWriter, status int, tmpl *template.Template, data any) {
	var body bytes.Buffer
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := tmpl.Execute(&body, data); err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("<!doctype html><html lang=\"en\"><title>Bastion</title><h1>Page Unavailable</h1><p>Reload the page to try again.</p></html>"))
		return
	}
	w.WriteHeader(status)
	_, _ = w.Write(body.Bytes())
}

func (h *Handler) readActionForm(w http.ResponseWriter, r *http.Request, sess *uiSession, limit int64) bool {
	if !h.verifyOrigin(r) {
		h.renderFormExpired(w, r, sess)
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	if err := r.ParseForm(); err != nil {
		h.renderError(w, r, sess, http.StatusBadRequest, messageInvalidForm)
		return false
	}
	if !h.verifySessionCSRFToken(sess, r.PostForm.Get("csrf_token")) {
		h.renderFormExpired(w, r, sess)
		return false
	}
	return true
}

type lifetimeView struct {
	Label string
	Class string
	Note  string
}

// grantLifetime describes a grant's lifetime: maxLifetime is its maximum
// lifetime from approval (zero for none), which only a grant that extends
// on use can reach.
func grantLifetime(label string, duration time.Duration, refresh bool, maxLifetime time.Duration) lifetimeView {
	if label == "never" {
		return lifetimeView{"No Expiry", "danger", "Ends on revocation, restart, or loss of enrollment access."}
	}
	if duration <= 0 {
		return lifetimeView{Label: "Lifetime Unavailable"}
	}
	label = shortDuration(duration)
	if refresh && maxLifetime > 0 {
		return lifetimeView{Label: label + " Idle", Note: "Extends on use, up to the maximum lifetime of " + shortDuration(maxLifetime) + " from approval."}
	}
	if refresh {
		return lifetimeView{Label: label + " Idle", Note: "Extends on use."}
	}
	return lifetimeView{Label: label + " Fixed"}
}

// shortDuration formats d in its largest whole unit: 7d, 12h, 30m.
func shortDuration(d time.Duration) string {
	switch {
	case d%(24*time.Hour) == 0:
		return fmt.Sprintf("%dd", d/(24*time.Hour))
	case d%time.Hour == 0:
		return fmt.Sprintf("%dh", d/time.Hour)
	case d%time.Minute == 0:
		return fmt.Sprintf("%dm", d/time.Minute)
	default:
		return d.String()
	}
}

type grantTerm struct {
	Lifetime  lifetimeView
	ExpiresAt string
	// EndsBy is when a grant that extends on use ends at the latest (its
	// maximum lifetime after approval), when later than ExpiresAt.
	EndsBy string
}

type grantAction struct {
	AuthorityID string
	GrantID     string
	CanRevoke   bool
	RevokeLabel string
	// RevokeText is the visible text of the touch swipe button; it says
	// "Revoke Grant" when the grant holds more than one permission, since
	// revoking any of its rows revokes all of them.
	RevokeText     string
	Approver       string
	ApproverName   string
	AutoApproved   bool
	AutoIntentID   string
	AutoDecider    string
	AutoModel      string
	AutoConfidence string
	LastUsedAt     string
}

type rightBadge struct {
	Label string
	Class string
}

type permissionRow struct {
	IconKind             string
	EvidenceKind         string
	CloudflareResource   string
	HideVerifiedID       bool
	WarningTipID         string
	Action               string
	Target               string
	EscapedTarget        string
	Dangerous            bool
	GitHubToken          bool
	GitHubTokenWarning   string
	DefaultBranch        credservice.DefaultBranchEvidence
	DefaultBranchPattern bool
	DefaultBranchName    string
	BranchOwner          string
	AllowDelete          bool
	AllowUpdate          bool
	IsTag                bool
	CanApprovePR         bool
	Unverified           bool
	// RepoProblem says why a repository failed its decision-time check.
	RepoProblem string
	// Unavailable marks a grant the page cannot describe.
	Unavailable    bool
	RepoID         int64
	IPRestricted   bool
	AllowedIPs     string
	ReportedIP     string
	Raw            bool
	RawDeliverable bool
	// Stored secret pairs: who stored it, the description that agent
	// supplied (shown as unverified) and whether it is deleted.
	StoredRedeem         bool
	StoredBy             string
	StoredDescription    string
	StoredGone           bool
	MaxRedemptions       int
	RemainingRedemptions *int
	Scoped               bool
	Scope                []string
	Extension            bool
	Term                 grantTerm
	Grant                *grantAction
}

func (r permissionRow) Warnings() []permissionWarning {
	return pairWarnings(r)
}

type repoRightItem struct {
	Badge         rightBadge
	EscapedTarget string
	Dangerous     bool
	CanApprovePR  bool
	Extension     bool
	Term          grantTerm
	Grant         *grantAction
}

type repoSubtargetRow struct {
	Target               string
	HasWrite             bool
	Rights               []rightBadge
	EscapedTarget        string
	Dangerous            bool
	DefaultBranch        credservice.DefaultBranchEvidence
	DefaultBranchPattern bool
	DefaultBranchName    string
	BranchOwner          string
	AllowDelete          bool
	AllowUpdate          bool
	IsTag                bool
	Extension            bool
	Term                 grantTerm
	Grant                *grantAction
}

type repoPermissionGroup struct {
	Name               string
	RepoID             int64
	ShowRepoID         bool
	Unverified         bool
	RepoProblem        string
	RepoRights         []repoRightItem
	DetailedRepoRights bool
	WriteBranches      []repoSubtargetRow
	BranchPermissions  []repoSubtargetRow
	PullRequests       []repoSubtargetRow
}

type permissionEntry struct {
	Repo *repoPermissionGroup
	Row  *permissionRow
}

type permissionInput struct {
	PairView credservice.ApprovePairView
	Row      permissionRow
}

type asideContext struct {
	ShowMeta  bool
	Meta      grantMetaContext
	ShowTerm  bool
	Term      grantTerm
	Grant     *grantAction
	CSRFToken string
}

func (a asideContext) HasContent() bool {
	return a.ShowMeta || a.ShowTerm || (a.Grant != nil && a.Grant.CanRevoke)
}

type grantMetaContext struct {
	ShowApprover bool
	Grant        *grantAction
}

type subtargetContext struct {
	Row   repoSubtargetRow
	Aside asideContext
}

type revokeContext struct {
	Grant     *grantAction
	CSRFToken string
}

type permissionListView struct {
	// Capabilities are the sets of pairs requested through a capability,
	// listed before Entries.
	Capabilities   []capabilityGroupView
	Entries        []permissionEntry
	SharedTerm     *grantTerm
	SharedApprover *grantAction
	CSRFToken      string
	CardClass      string
}

func (v permissionListView) RowAside(term grantTerm, grant *grantAction) asideContext {
	meta := v.GrantMeta(grant)
	showMeta := grant != nil && (meta.ShowApprover || grant.LastUsedAt != "")
	showTerm := v.SharedTerm == nil || term != *v.SharedTerm
	return asideContext{
		ShowMeta:  showMeta,
		Meta:      meta,
		ShowTerm:  showTerm,
		Term:      term,
		Grant:     grant,
		CSRFToken: v.CSRFToken,
	}
}

func (v permissionListView) GrantMeta(grant *grantAction) grantMetaContext {
	return grantMetaContext{
		ShowApprover: hasGrantApprover(grant) && (v.SharedApprover == nil || !sameGrantApprover(grant, v.SharedApprover)),
		Grant:        grant,
	}
}

func (v permissionListView) Subtarget(row repoSubtargetRow) subtargetContext {
	return subtargetContext{
		Row:   row,
		Aside: v.RowAside(row.Term, row.Grant),
	}
}

func (v permissionListView) Revoke(grant *grantAction) revokeContext {
	return revokeContext{Grant: grant, CSRFToken: v.CSRFToken}
}

var repoPermissionBadges = map[string]rightBadge{
	githubpolicy.PermContentsRead:      {Label: "Contents:Read", Class: "right-read"},
	githubpolicy.PermContentsWrite:     {Label: "Contents:Write", Class: "right-write"},
	githubpolicy.PermPullRequestsRead:  {Label: "PR:Read", Class: "right-pr"},
	githubpolicy.PermPullRequestsWrite: {Label: "PR:Write", Class: "right-pr"},
	githubpolicy.PermIssuesRead:        {Label: "Issues:Read", Class: "right-issue"},
	githubpolicy.PermIssuesWrite:       {Label: "Issues:Write", Class: "right-issue"},
	githubpolicy.PermActionsRead:       {Label: "Actions:Read", Class: "right-read"},
	githubpolicy.PermActionsWrite:      {Label: "Actions:Write", Class: "right-ci-rerun"},
}

func repoPermissionBadge(permission, fallback string) rightBadge {
	if badge, ok := repoPermissionBadges[permission]; ok {
		return badge
	}
	return rightBadge{Label: strings.TrimPrefix(fallback, "GitHub "), Class: "right-default"}
}

var permissionActions = map[string]string{
	githubpolicy.PermToken:             githubpolicy.TokenLabel,
	githubpolicy.PermContentsRead:      "GitHub Contents:Read",
	githubpolicy.PermContentsWrite:     "GitHub Contents:Write",
	githubpolicy.PermPullRequestsRead:  "GitHub PR:Read",
	githubpolicy.PermPullRequestsWrite: "GitHub PR:Write",
	githubpolicy.PermIssuesRead:        "GitHub Issues:Read",
	githubpolicy.PermIssuesWrite:       "GitHub Issues:Write",
	githubpolicy.PermActionsRead:       "GitHub Actions:Read",
	githubpolicy.PermActionsWrite:      "GitHub Actions:Write",
	githubpolicy.PermProjectsRead:      "GitHub Projects:Read",
	githubpolicy.PermProjectsWrite:     "GitHub Projects:Write",
	"aws:assume":                       "AWS:Assume",
	"hcloud:read":                      "Hetzner Cloud:Read",
	"hcloud:write":                     "Hetzner Cloud:Write",
	"hcloud:dangerous":                 "Hetzner Cloud:Dangerous",
	"hcloud:dns":                       "Hetzner Cloud:DNS",
	"hetzner:storage:read":             "Hetzner Storage:Read",
	"hetzner:storage:write":            "Hetzner Storage:Write",
	"hetzner:storage:dangerous":        "Hetzner Storage:Dangerous",
	secretpolicy.PermTokenUse:          "Secret:Use",
	secretpolicy.PermTokenRaw:          "Secret:Raw",
	secretpolicy.PermTokenRedeem:       "Secret:Redeem",
	secretpolicy.PermTokenDelete:       "Secret:Delete",
	sshpolicy.PermSignCommit:           "Signing:Commit",
	sshpolicy.PermSignTag:              "Signing:Tag",
	logpolicy.PermLogs:                 "Gateway Logs:Read",
}

func permissionAction(permission string) string {
	if action := permissionActions[permission]; action != "" {
		return action
	}
	if scope, ok := strings.CutPrefix(permission, cloudflare.PermissionPrefix); ok && scope != "" {
		return "Cloudflare:" + scope
	}
	if strings.HasPrefix(permission, sshpolicy.PermissionPrefix) {
		box, account, mode, err := sshpolicy.ParsePermission(permission, nil)
		if err == nil && box != "" {
			switch mode {
			case "exec":
				return "SSH:Exec as " + account
			default:
				return "SSH:Shell as " + account
			}
		}
	}
	return ""
}

func newPermissionRow(pair grants.Pair, repoName string, scope []grants.Pair) (permissionRow, bool) {
	row := permissionRow{
		IconKind: permissionIconKind(pair.Permission),
		Action:   permissionAction(pair.Permission), Target: pair.Target.String(),
		Dangerous:   pair.Permission == "hcloud:dangerous" || pair.Permission == "hetzner:storage:dangerous" || pair.Permission == githubpolicy.PermToken,
		GitHubToken: pair.Permission == githubpolicy.PermToken,
		Scoped:      scope != nil,
	}
	if row.GitHubToken {
		row.GitHubTokenWarning = githubpolicy.TokenWarning
	}
	if row.Action == "" || pair.Target.Kind < grants.TargetNone || pair.Target.Kind >= grantval.TargetKindCount ||
		(pair.Target.Kind == grants.TargetNone && !sshpolicy.IsSignPermission(pair.Permission) && pair.Permission != logpolicy.PermLogs && pair.Permission != githubpolicy.PermToken) ||
		(pair.Target.Kind != grants.TargetNone && strings.TrimSpace(row.Target) == "") {
		return row, false
	}
	if repoName != "" {
		repo := pair.Target.Owner + "/" + pair.Target.Repo
		row.Target = repoName + strings.TrimPrefix(row.Target, repo)
	}
	if strings.ContainsFunc(row.Target, func(r rune) bool { return r >= utf8.RuneSelf }) {
		row.EscapedTarget = strconv.QuoteToASCII(row.Target)
	}
	for _, boundary := range scope {
		row.Scope = append(row.Scope, boundary.Target.String())
	}
	return row, true
}

type intentCeilingRuleView struct {
	Action             string
	Raw                string
	Dangerous          bool
	RawSecret          bool
	GitHubToken        bool
	GitHubTokenWarning string
	CanApprovePR       bool
}

type intentApproveView struct {
	IntentID      string
	Text          string
	LineCount     int
	ByteCount     int
	Scope         []string
	LifetimeLabel string
	Ceiling       []intentCeilingRuleView
}

func countIntentLines(text string) int {
	if text == "" {
		return 0
	}
	norm := strings.TrimSuffix(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	return strings.Count(norm, "\n") + 1
}

type approveViewData struct {
	pageData
	View             *credservice.ApprovePageView
	Intent           *intentApproveView
	Permissions      permissionListView
	ExpiresAt        string
	HasRemaining     bool
	RemainingSeconds int
	RefreshURL       string
	CloseTab         bool
	AllVerified      bool
	Notice           string
	NoticeClass      string
	CanDecide        bool
}

func (h *Handler) approvalView(ctx context.Context, w http.ResponseWriter, r *http.Request, sess *uiSession, id string) (*credservice.ApprovePageView, bool) {
	view, err := h.svc.ReviewRequest(ctx, id, sess.sub, sess.groups)
	switch {
	case errors.Is(err, credservice.ErrApproverSessionEnded):
		h.rejectUnauthenticated(w, r)
	case errors.Is(err, credservice.ErrRequestReplaced):
		// The form was for an earlier request; never show the new one in its place.
		http.Redirect(w, r, "/", http.StatusSeeOther)
	case errors.Is(err, credservice.ErrNotAuthorized):
		h.renderError(w, r, sess, http.StatusForbidden, "Your account cannot review this request.")
	case errors.Is(err, credservice.ErrRequestNotFound):
		h.renderError(w, r, sess, http.StatusNotFound, "This access request was not found. Ask the agent to send a new request if access is still needed.")
	case err != nil || view == nil:
		h.renderError(w, r, sess, http.StatusServiceUnavailable, approvalDetailsMissing)
	default:
		return view, true
	}
	return nil, false
}

// repoProblemText says why a repository failed its decision-time check,
// or nothing when the failure has no repository cause.
func repoProblemText(err error) string {
	cause, ok := credservice.RepositoryCauseOf(err)
	if !ok {
		return ""
	}
	switch cause {
	case credservice.RepositoryNotFound:
		return "GitHub does not show this repository to Bastion's GitHub credential any more. It was deleted, renamed, or made inaccessible."
	case credservice.RepositoryLookupFailed:
		return "Bastion could not check this repository with GitHub. Try again."
	case credservice.RepositoryRateLimited:
		msg := "GitHub is rate limiting Bastion's GitHub credential, so Bastion could not check this repository."
		var limited *githubpolicy.RateLimitError
		if errors.As(err, &limited) {
			return msg + " Try again after " + limited.RetryAfter.String() + "."
		}
		return msg + " Try again later."
	case credservice.RepositoryMoved:
		return "GitHub reports that this repository was renamed or transferred. The agent must request it under its current name."
	case credservice.RepositoryLookupRefused:
		return "GitHub refused Bastion's lookup of this repository: Bastion's GitHub credential may lack access to it, or GitHub may be applying a secondary rate limit. Retrying immediately will not help."
	case credservice.RepositoryIdentityChanged:
		return "This name now leads to a different repository than the one requested. It was deleted and recreated, or another repository took its name."
	default:
		return "Bastion could not check this repository with GitHub."
	}
}

func reviewRows(view *credservice.ApprovePageView, failed *credservice.ApprovalEvidenceError) (approveViewData, string) {
	data := approveViewData{View: view, AllVerified: true}
	identity := view.Identity
	if view.Intent != nil {
		if view.Intent.IntentID == "" || strings.TrimSpace(view.Intent.Text) == "" ||
			(view.State == credservice.RequestPending &&
				(view.Terms == "" || view.RequestNonce == "" || identity.Name == "" || identity.Client == "")) {
			return data, approvalDetailsMissing
		}
		ceiling := make([]intentCeilingRuleView, 0, len(view.Intent.Ceiling))
		for _, r := range view.Intent.Ceiling {
			raw := r.Permission
			if r.Target != "" {
				raw += " " + r.Target
			}
			isDangerous := r.Permission == "hcloud:dangerous" ||
				r.Permission == "hetzner:storage:dangerous" ||
				r.Permission == githubpolicy.PermToken
			if r.Permission == githubpolicy.PermContentsWrite && r.Target != "" {
				_, ref, hasRef := strings.Cut(r.Target, "@")
				if !hasRef || !strings.HasPrefix(ref, "agent/{agent}/") {
					isDangerous = true
				}
			}
			item := intentCeilingRuleView{
				Action:       permissionAction(r.Permission),
				Raw:          raw,
				Dangerous:    isDangerous,
				RawSecret:    r.Permission == secretpolicy.PermTokenRaw,
				GitHubToken:  r.Permission == githubpolicy.PermToken,
				CanApprovePR: r.Permission == githubpolicy.PermPullRequestsWrite,
			}
			if item.GitHubToken {
				item.GitHubTokenWarning = githubpolicy.TokenWarning
			}
			ceiling = append(ceiling, item)
		}
		lifetimeLabel := view.Lifetime
		if lifetimeLabel == "" && view.Intent.Lifetime > 0 {
			lifetimeLabel = grantval.FormatLifetime(view.Intent.Lifetime)
		}
		data.Intent = &intentApproveView{
			IntentID:      view.Intent.IntentID,
			Text:          view.Intent.Text,
			LineCount:     countIntentLines(view.Intent.Text),
			ByteCount:     len(view.Intent.Text),
			Scope:         slices.Clone(view.Intent.Scope),
			LifetimeLabel: lifetimeLabel,
			Ceiling:       ceiling,
		}
		data.CanDecide = view.State == credservice.RequestPending
		return data, ""
	}
	if len(view.Pairs) == 0 || !slices.EqualFunc(view.PairViews, view.Pairs, func(p credservice.ApprovePairView, pair grants.Pair) bool {
		return p.Pair == pair && (p.Lifetime == "never" || p.AccessDuration > 0)
	}) || (view.State == credservice.RequestPending &&
		(view.Terms == "" || view.RequestNonce == "" || identity.Name == "" || identity.Client == "")) {
		return data, approvalDetailsMissing
	}
	inputs := make([]permissionInput, 0, len(view.PairViews))
	for i, pv := range view.PairViews {
		row, ok := reviewPermission(pv)
		if !ok {
			return data, approvalTargetError
		}
		row.HideVerifiedID = true
		if row.Raw {
			row.WarningTipID = fmt.Sprintf("unsafe-tip-%d", i)
		} else if row.GitHubToken {
			row.WarningTipID = fmt.Sprintf("github-token-tip-%d", i)
		}
		row.Term = grantTerm{Lifetime: grantLifetime(pv.Lifetime, pv.AccessDuration, pv.Refresh, pv.MaxLifetime)}
		row.Extension = pv.Extension
		if failed != nil && failed.Matches(pv.Pair) {
			row.Unverified = true
			row.RepoProblem = repoProblemText(failed.Cause)
		}
		data.AllVerified = data.AllVerified && !row.Unverified
		inputs = append(inputs, permissionInput{PairView: pv, Row: row})
	}
	colliding := collidingRepoNames(view.PairViews)
	keys := make([]capabilityGroupKey, len(view.PairViews))
	for i, pv := range view.PairViews {
		keys[i] = capabilityGroupKey{Ref: pv.Capability, DefID: pv.CapabilityDefID}
	}
	groups, grouped, rest := splitCapabilityInputs(inputs, keys)
	sharedTerm, _ := sharedTermAndApprover(inputs)
	entries, ok := buildPermissionEntriesWith(rest, colliding, sharedTerm, nil)
	if !ok {
		return data, approvalTargetError
	}
	data.Permissions = permissionListView{
		Entries:    entries,
		SharedTerm: sharedTerm,
		CardClass:  "card permissions",
	}
	for _, key := range groups {
		groupInputs := grouped[key]
		description := ""
		for _, in := range groupInputs {
			if in.PairView.CapabilityDescription != "" {
				description = in.PairView.CapabilityDescription
				break
			}
		}
		if description == "" {
			for _, d := range view.Capabilities {
				if d.Name == key.Ref.Name {
					description = d.Description
					break
				}
			}
		}
		groupShared, _ := sharedTermAndApprover(groupInputs)
		if sharedTerm != nil {
			groupShared = sharedTerm
		}
		group, ok := buildCapabilityGroup(key.Ref, description, groupInputs, colliding, permissionListView{SharedTerm: groupShared})
		if !ok {
			return data, approvalTargetError
		}
		if sharedTerm == nil && groupShared != nil {
			group.SharedTerm = groupShared
		}
		data.Permissions.Capabilities = append(data.Permissions.Capabilities, group)
	}
	data.CanDecide = view.State == credservice.RequestPending
	return data, ""
}

func hasGrantApprover(g *grantAction) bool {
	return g != nil && (g.AutoApproved || g.AutoIntentID != "" || g.Approver != "")
}

func sameGrantApprover(a, b *grantAction) bool {
	if !hasGrantApprover(a) || !hasGrantApprover(b) {
		return false
	}
	return a.AutoApproved == b.AutoApproved &&
		a.AutoIntentID == b.AutoIntentID &&
		a.AutoDecider == b.AutoDecider &&
		a.AutoModel == b.AutoModel &&
		a.AutoConfidence == b.AutoConfidence &&
		a.Approver == b.Approver &&
		a.ApproverName == b.ApproverName
}

func sameGrantID(a, b *grantAction) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return a.GrantID == b.GrantID
}

func repoGroupKeyAndName(pv credservice.ApprovePairView) (string, string) {
	name := pv.RepoFullName
	if name == "" {
		name = pv.Pair.Target.Owner + "/" + pv.Pair.Target.Repo
	}
	if pv.RepoID > 0 {
		return fmt.Sprintf("id:%d", pv.RepoID), name
	}
	return "slug:" + strings.ToLower(pv.Pair.Target.Owner+"/"+pv.Pair.Target.Repo), name
}

func isGitHubRepoTargetKind(kind grants.TargetKind) bool {
	return kind == grants.TargetRepo || kind == grants.TargetRepoBranch || kind == grants.TargetRepoTag
}

func collidingRepoNames(pvs []credservice.ApprovePairView) map[string]bool {
	keysByName := make(map[string]map[string]struct{})
	for _, pv := range pvs {
		if !githubpolicy.IsPermission(pv.Pair.Permission) || !isGitHubRepoTargetKind(pv.Pair.Target.Kind) {
			continue
		}
		if _, ok := reviewPermission(pv); !ok {
			continue
		}
		key, name := repoGroupKeyAndName(pv)
		norm := strings.ToLower(name)
		keys := keysByName[norm]
		if keys == nil {
			keys = make(map[string]struct{})
			keysByName[norm] = keys
		}
		keys[key] = struct{}{}
	}
	var colliding map[string]bool
	for norm, keys := range keysByName {
		if len(keys) > 1 {
			if colliding == nil {
				colliding = make(map[string]bool)
			}
			colliding[norm] = true
		}
	}
	return colliding
}

// sharedTermAndApprover returns the term and the approver every input
// shares, or nil for each that differs.
func sharedTermAndApprover(inputs []permissionInput) (*grantTerm, *grantAction) {
	var sharedTerm *grantTerm
	if len(inputs) > 0 {
		first := inputs[0].Row.Term
		same := true
		for _, in := range inputs[1:] {
			if in.Row.Term != first {
				same = false
				break
			}
		}
		if same {
			sharedTerm = &first
		}
	}

	var sharedApprover *grantAction
	if len(inputs) > 0 && hasGrantApprover(inputs[0].Row.Grant) {
		first := inputs[0].Row.Grant
		same := true
		for _, in := range inputs[1:] {
			if !sameGrantApprover(in.Row.Grant, first) {
				same = false
				break
			}
		}
		if same {
			cp := *first
			sharedApprover = &cp
		}
	}
	return sharedTerm, sharedApprover
}

// buildPermissionEntriesWith builds the rows of inputs for a list whose
// shared term and approver are sharedTerm and sharedApprover.
func buildPermissionEntriesWith(inputs []permissionInput, colliding map[string]bool, sharedTerm *grantTerm, sharedApprover *grantAction) ([]permissionEntry, bool) {
	repoEntries := make([]permissionEntry, 0, len(inputs))
	repoBranches := make([][]repoSubtargetRow, 0, len(inputs))
	otherEntries := make([]permissionEntry, 0, len(inputs))
	repoIndex := make(map[string]int)
	for _, in := range inputs {
		pv := in.PairView
		row := in.Row
		if !githubpolicy.IsPermission(pv.Pair.Permission) {
			r := row
			otherEntries = append(otherEntries, permissionEntry{Row: &r})
			continue
		}

		key, name := repoGroupKeyAndName(pv)
		idx, ok := repoIndex[key]
		if !ok {
			group := &repoPermissionGroup{
				Name:       name,
				RepoID:     pv.RepoID,
				ShowRepoID: pv.RepoID > 0 && colliding[strings.ToLower(name)],
				Unverified: row.Unverified,
			}
			repoEntries = append(repoEntries, permissionEntry{Repo: group})
			repoBranches = append(repoBranches, nil)
			idx = len(repoEntries) - 1
			repoIndex[key] = idx
		}
		group := repoEntries[idx].Repo
		group.Unverified = group.Unverified || row.Unverified
		if group.RepoProblem == "" {
			group.RepoProblem = row.RepoProblem
		}

		badge := repoPermissionBadge(pv.Pair.Permission, row.Action)
		switch pv.Pair.Target.Kind {
		case grants.TargetRepo:
			item := repoRightItem{
				Badge:         badge,
				EscapedTarget: row.EscapedTarget,
				Dangerous:     row.Dangerous,
				CanApprovePR:  row.CanApprovePR,
				Extension:     row.Extension,
				Term:          row.Term,
				Grant:         row.Grant,
			}
			showApprover := hasGrantApprover(item.Grant) && (sharedApprover == nil || !sameGrantApprover(item.Grant, sharedApprover))
			if (sharedTerm == nil || item.Term != *sharedTerm) || item.EscapedTarget != "" || item.Extension || item.Dangerous || item.CanApprovePR ||
				showApprover || (item.Grant != nil && item.Grant.LastUsedAt != "") {
				group.DetailedRepoRights = true
			}
			group.RepoRights = append(group.RepoRights, item)
		case grants.TargetRepoBranch:
			isWrite := pv.Pair.Permission == githubpolicy.PermContentsWrite
			target := pv.Pair.Target.Branch
			if pv.Pair.Target.AllowDelete {
				target += " delete"
			}
			repoBranches[idx] = appendRepoSubtarget(repoBranches[idx], target, badge, isWrite, row)
		case grants.TargetRepoTag:
			isWrite := pv.Pair.Permission == githubpolicy.PermContentsWrite
			target := "tag:" + pv.Pair.Target.Tag
			if pv.Pair.Target.AllowDelete {
				target += " delete"
			}
			if pv.Pair.Target.AllowUpdate {
				target += " update"
			}
			repoBranches[idx] = appendRepoSubtarget(repoBranches[idx], target, badge, isWrite, row)
		default:
			return nil, false
		}
	}
	for i, branches := range repoBranches {
		group := repoEntries[i].Repo
		for _, b := range branches {
			if b.HasWrite {
				group.WriteBranches = append(group.WriteBranches, b)
			} else {
				group.BranchPermissions = append(group.BranchPermissions, b)
			}
		}
	}
	return append(repoEntries, otherEntries...), true
}

func appendRepoSubtarget(list []repoSubtargetRow, target string, badge rightBadge, isWrite bool, row permissionRow) []repoSubtargetRow {
	for i := range list {
		existing := &list[i]
		if existing.Target == target &&
			existing.Term == row.Term &&
			existing.Extension == row.Extension &&
			existing.EscapedTarget == row.EscapedTarget &&
			existing.AllowDelete == row.AllowDelete &&
			existing.AllowUpdate == row.AllowUpdate &&
			existing.IsTag == row.IsTag &&
			sameGrantID(existing.Grant, row.Grant) {
			if isWrite {
				existing.HasWrite = true
			} else if !slices.Contains(existing.Rights, badge) {
				existing.Rights = append(existing.Rights, badge)
			}
			existing.Dangerous = existing.Dangerous || row.Dangerous
			existing.DefaultBranch = mergeDefaultBranchEvidence(existing.DefaultBranch, row.DefaultBranch)
			existing.DefaultBranchPattern = existing.DefaultBranchPattern || row.DefaultBranchPattern
			if existing.DefaultBranchName == "" {
				existing.DefaultBranchName = row.DefaultBranchName
			}
			if existing.BranchOwner == "" {
				existing.BranchOwner = row.BranchOwner
			}
			return list
		}
	}
	var rights []rightBadge
	if !isWrite {
		rights = []rightBadge{badge}
	}
	return append(list, repoSubtargetRow{
		Target:               target,
		HasWrite:             isWrite,
		Rights:               rights,
		EscapedTarget:        row.EscapedTarget,
		Dangerous:            row.Dangerous,
		DefaultBranch:        row.DefaultBranch,
		DefaultBranchPattern: row.DefaultBranchPattern,
		DefaultBranchName:    row.DefaultBranchName,
		BranchOwner:          row.BranchOwner,
		AllowDelete:          row.AllowDelete,
		AllowUpdate:          row.AllowUpdate,
		IsTag:                row.IsTag,
		Extension:            row.Extension,
		Term:                 row.Term,
		Grant:                row.Grant,
	})
}

func mergeDefaultBranchEvidence(a, b credservice.DefaultBranchEvidence) credservice.DefaultBranchEvidence {
	switch {
	case a == credservice.DefaultBranchConfirmedDefault || b == credservice.DefaultBranchConfirmedDefault:
		return credservice.DefaultBranchConfirmedDefault
	case a == credservice.DefaultBranchUnchecked || b == credservice.DefaultBranchUnchecked:
		return credservice.DefaultBranchUnchecked
	case a == credservice.DefaultBranchConfirmedNotDefault || b == credservice.DefaultBranchConfirmedNotDefault:
		return credservice.DefaultBranchConfirmedNotDefault
	default:
		return credservice.DefaultBranchNone
	}
}

func reviewPermission(pv credservice.ApprovePairView) (permissionRow, bool) {
	row, ok := newPermissionRow(pv.Pair, pv.RepoFullName, pv.Scope)
	if pv.OutsideAgentPrefix || pv.AllowDelete || pv.AllowUpdate {
		row.Dangerous = true
	}
	row.DefaultBranch = pv.DefaultBranch
	row.DefaultBranchPattern = pv.DefaultBranch.IsDefault() && strings.Contains(pv.Pair.Target.Branch, "*")
	row.DefaultBranchName = pv.DefaultBranchName
	row.BranchOwner = pv.BranchOwner
	row.AllowDelete = pv.AllowDelete
	row.AllowUpdate = pv.AllowUpdate
	row.IsTag = pv.Pair.Target.Kind == grants.TargetRepoTag
	row.CanApprovePR = pv.Pair.Permission == githubpolicy.PermPullRequestsWrite
	row.IPRestricted = pv.AWSIPLocked
	row.AllowedIPs = strings.Join(pv.AWSSourceIPs, ", ")
	row.ReportedIP = pv.AWSSourceIP
	row.Raw = pv.Pair.Permission == secretpolicy.PermTokenRaw
	row.RawDeliverable = pv.RawDeliverable
	row.StoredRedeem = pv.Pair.Permission == secretpolicy.PermTokenRedeem
	row.StoredBy, row.StoredDescription, row.StoredGone = pv.StoredBy, pv.StoredDescription, pv.StoredGone
	row.MaxRedemptions = pv.MaxRedemptions
	row.RemainingRedemptions = pv.RemainingRedemptions
	row.RepoID = pv.RepoID
	row.CloudflareResource = pv.CloudflareResource
	switch {
	case githubpolicy.IsPermission(pv.Pair.Permission):
		row.EvidenceKind = "Repository"
		row.Unverified = pv.RepoID <= 0 || pv.RepoFullName == ""
	case cloudflare.IsPermission(pv.Pair.Permission):
		row.EvidenceKind = "Cloudflare zone"
		if pv.Pair.Target.Cloudflare == cloudflare.AccountTarget {
			row.EvidenceKind = "Cloudflare account"
		}
		row.Unverified = pv.CloudflareResource == ""
	case secretpolicy.IsStoredPermission(pv.Pair.Permission):
		// A deleted stored secret cannot be approved: block the Approve
		// button as for any target that no longer checks out.
		row.EvidenceKind = "Stored secret"
		row.Unverified = pv.StoredGone
	}
	return row, ok
}

func (h *Handler) routeApprove(w http.ResponseWriter, r *http.Request, sess *uiSession) {
	path := strings.TrimPrefix(r.URL.Path, "/approve/")
	id, action, hasAction := strings.Cut(path, "/")
	if !requestid.Valid(id) || (hasAction && action != "continue" && action != "decline") {
		h.renderError(w, r, sess, http.StatusNotFound, messageNotFound)
		return
	}
	ctx := h.actorCtx(r, sess)
	if !hasAction && r.Method == http.MethodGet {
		h.renderApprove(ctx, w, r, sess, id, http.StatusOK, "", "", nil)
		return
	}
	if !hasAction || r.Method != http.MethodPost {
		h.renderError(w, r, sess, http.StatusMethodNotAllowed, messageMethod)
		return
	}
	if !h.readActionForm(w, r, sess, 4096) {
		return
	}

	ctx = credservice.WithRequestNonce(ctx, r.PostForm.Get("request_nonce"))
	view, ok := h.approvalView(ctx, w, r, sess, id)
	if !ok {
		return
	}
	data, problem := reviewRows(view, nil)
	switch {
	case problem != "":
		h.renderError(w, r, sess, http.StatusServiceUnavailable, problem)
		return
	case !data.CanDecide:
		h.writeReview(w, r, sess, http.StatusConflict, data)
		return
	case action == "continue" && !data.AllVerified:
		h.writeReview(w, r, sess, http.StatusConflict, data)
		return
	}

	var err error
	if action == "continue" {
		_, err = h.svc.ApproveRequest(credservice.WithApprovalTerms(ctx, r.PostForm.Get("approval_terms")), id, sess.sub, sess.groups)
	} else {
		err = h.svc.DeclineRequest(ctx, id, sess.sub, sess.groups)
	}
	var failed *credservice.ApprovalEvidenceError
	switch {
	case err == nil:
		h.renderApproveDecision(ctx, w, r, sess, id, http.StatusOK)
	case errors.Is(err, credservice.ErrApproverSessionEnded):
		h.rejectUnauthenticated(w, r)
	case errors.As(err, &failed):
		h.renderApprove(ctx, w, r, sess, id, http.StatusConflict, "", "", failed)
	case errors.Is(err, credservice.ErrRequestReplaced):
		// The form was for an earlier request; never show the new one in its place.
		http.Redirect(w, r, "/", http.StatusSeeOther)
	case errors.Is(err, credservice.ErrApprovalTermsChanged):
		h.renderApprove(ctx, w, r, sess, id, http.StatusConflict, approvalTermsChanged, "warning", nil)
	case errors.Is(err, credservice.ErrStoredSecretGone):
		h.renderApprove(ctx, w, r, sess, id, http.StatusConflict, "A stored secret in this request has been deleted, so it cannot be approved. Decline it; the agent can ask again if the secret is stored again.", "warning", nil)
	case errors.Is(err, credservice.ErrRequestNotPending), errors.Is(err, credservice.ErrInvalidSession):
		h.renderApprove(ctx, w, r, sess, id, http.StatusConflict, "", "", nil)
	case errors.Is(err, credservice.ErrNotAuthorized):
		h.renderError(w, r, sess, http.StatusForbidden, "Your account cannot review this request.")
	case errors.Is(err, credservice.ErrRequestNotFound):
		h.renderError(w, r, sess, http.StatusNotFound, messageNotFound)
	default:
		h.renderApprove(ctx, w, r, sess, id, http.StatusServiceUnavailable, "Bastion could not save your decision. Review the request and try again.", "danger", nil)
	}
}

func (h *Handler) renderApprove(ctx context.Context, w http.ResponseWriter, r *http.Request, sess *uiSession, id string, status int, notice, class string, failed *credservice.ApprovalEvidenceError) {
	h.renderApprovePage(ctx, w, r, sess, id, status, notice, class, failed, false)
}

func (h *Handler) renderApproveDecision(ctx context.Context, w http.ResponseWriter, r *http.Request, sess *uiSession, id string, status int) {
	h.renderApprovePage(ctx, w, r, sess, id, status, "", "", nil, true)
}

func (h *Handler) renderApprovePage(ctx context.Context, w http.ResponseWriter, r *http.Request, sess *uiSession, id string, status int, notice, class string, failed *credservice.ApprovalEvidenceError, closeTab bool) {
	view, ok := h.approvalView(ctx, w, r, sess, id)
	if !ok {
		return
	}
	data, problem := reviewRows(view, failed)
	if problem != "" {
		h.renderError(w, r, sess, http.StatusServiceUnavailable, problem)
		return
	}
	data.Notice, data.NoticeClass = notice, class
	data.CloseTab = closeTab && (view.State == credservice.RequestApproved || view.State == credservice.RequestDeclined)
	h.writeReview(w, r, sess, status, data)
}

func (h *Handler) writeReview(w http.ResponseWriter, r *http.Request, sess *uiSession, status int, data approveViewData) {
	var title string
	if data.Intent != nil {
		switch data.View.State {
		case credservice.RequestPending:
			title = "Approve Intent"
		case credservice.RequestApproved:
			title = "Intent Approved"
		case credservice.RequestDeclined:
			title = "Intent Declined"
		case credservice.RequestExpired:
			title = "Intent Expired"
		case credservice.RequestCanceled:
			title = "Intent Canceled"
		default:
			h.renderError(w, r, sess, http.StatusServiceUnavailable, approvalDetailsMissing)
			return
		}
	} else {
		switch data.View.State {
		case credservice.RequestPending:
			title = "Approve Access"
		case credservice.RequestApproved:
			title = "Access Approved"
		case credservice.RequestDeclined:
			title = "Request Declined"
		case credservice.RequestExpired:
			title = "Request Expired"
		case credservice.RequestCanceled:
			title = "Request Canceled"
		default:
			h.renderError(w, r, sess, http.StatusServiceUnavailable, approvalDetailsMissing)
			return
		}
	}
	page, ok := h.authPage(w, r, sess, title)
	if ok {
		if data.View.State == credservice.RequestPending {
			page.Script = countdownAssetURL
			if data.View.RequestID != "" {
				data.RefreshURL = "/approve/" + url.PathEscape(data.View.RequestID)
			}
			remaining := data.View.ExpiresIn
			deadline := data.View.ExpiresAt
			if remaining <= 0 && !deadline.IsZero() {
				remaining = deadline.Sub(h.now())
			}
			if deadline.IsZero() && remaining > 0 {
				deadline = h.now().UTC().Add(remaining)
			}
			if !deadline.IsZero() {
				data.ExpiresAt = deadline.UTC().Format(time.RFC3339)
			}
			if remaining > 0 || !deadline.IsZero() {
				data.HasRemaining = true
				if remaining > 0 {
					data.RemainingSeconds = int((remaining + time.Second - 1) / time.Second)
				}
			}
		} else if data.CloseTab {
			page.Script = countdownAssetURL
		}
		data.pageData = page
		renderPage(w, status, h.approveTmpl, data)
	}
}

type activeIntentView struct {
	AuthorityID     string
	ID              string
	Text            string
	Scope           []string
	Lifetime        string
	ApprovedBy      string
	ExpiresAt       string
	CachedDecisions int
	CanManage       bool
}

type activeAgent struct {
	credservice.SessionView
	Summary       string
	ExpirySummary string
	RiskMarkers   []string
	ActiveIntents []activeIntentView
	Permissions   permissionListView
}

func (a activeAgent) HasDetails() bool {
	return a.Identity.Fingerprint != "" ||
		!a.Identity.EnrolledAt.IsZero() ||
		!a.LastUsedAt.IsZero() ||
		!a.Identity.CertificateExpires.IsZero() ||
		!a.Identity.EnrollmentExpires.IsZero() ||
		!a.AuthorityExpires.IsZero()
}

type sessionsViewData struct {
	pageData
	Snapshot     *credservice.StatusSnapshot
	Agents       []activeAgent
	CanRevokeAll bool
}

func countText(n int, singular, plural string) string {
	if n == 1 {
		return "1 " + singular
	}
	return fmt.Sprintf("%d %s", n, plural)
}

func agentRiskMarkers(inputs []permissionInput) []string {
	var hasDefaultBranch, hasDangerous, hasUnsafe, hasUnknown bool
	for _, in := range inputs {
		if in.Row.Unavailable || in.Row.Unverified {
			hasUnknown = true
		}
		if in.Row.DefaultBranch.IsDefault() {
			hasDefaultBranch = true
		} else if in.Row.Dangerous {
			hasDangerous = true
		}
		if in.Row.Raw {
			hasUnsafe = true
		}
	}
	var markers []string
	if hasDefaultBranch {
		markers = append(markers, "Default Branch")
	}
	if hasDangerous {
		markers = append(markers, "Dangerous")
	}
	if hasUnsafe {
		markers = append(markers, "Unsafe")
	}
	if hasUnknown {
		markers = append(markers, "Unknown")
	}
	return markers
}

func agentSummaryParts(identity credservice.SessionView, entries []permissionEntry, capabilityGroups []capabilityGroupView) (string, string) {
	var parts []string
	if len(identity.Grants) > 0 {
		parts = append(parts, countText(len(identity.Grants), "grant", "grants"))
		repos := make(map[string]struct{})
		for _, entry := range entries {
			if entry.Repo != nil {
				repos[entry.Repo.Name] = struct{}{}
			}
		}
		for _, group := range capabilityGroups {
			for _, entry := range group.List.Entries {
				if entry.Repo != nil {
					repos[entry.Repo.Name] = struct{}{}
				}
			}
		}
		if len(repos) > 0 {
			parts = append(parts, countText(len(repos), "repository", "repositories"))
		}
	} else {
		parts = append(parts, "No active grants")
	}
	if len(identity.Intents) > 0 {
		parts = append(parts, countText(len(identity.Intents), "intent", "intents"))
	}
	if identity.PendingRequests > 0 {
		parts = append(parts, countText(identity.PendingRequests, "pending request", "pending requests"))
	}
	if identity.StoredSecrets > 0 {
		parts = append(parts, countText(identity.StoredSecrets, "stored secret", "stored secrets"))
	}
	if identity.HasSSHCertificate {
		parts = append(parts, "Live SSH certificate")
	}

	var soonest time.Time
	expiries := make(map[string]struct{})
	neverCount := 0
	for _, g := range identity.Grants {
		if g.Lifetime == "never" {
			neverCount++
		}
		if !g.ExpiresAt.IsZero() {
			expiries[displayDate(g.ExpiresAt)] = struct{}{}
			if soonest.IsZero() || g.ExpiresAt.Before(soonest) {
				soonest = g.ExpiresAt
			}
		}
	}
	var expiry string
	switch {
	case !soonest.IsZero():
		switch {
		case neverCount == 1:
			expiry = "Soonest expiry " + displayDate(soonest) + " · 1 grant has no expiry"
		case neverCount > 1:
			expiry = fmt.Sprintf("Soonest expiry %s · %d grants have no expiry", displayDate(soonest), neverCount)
		case len(expiries) > 1:
			expiry = "Soonest expiry " + displayDate(soonest)
		default:
			expiry = "Expires " + displayDate(soonest)
		}
	case neverCount > 0:
		expiry = "No Expiry"
	case !identity.AuthorityExpires.IsZero():
		expiry = "Ends by " + displayDate(identity.AuthorityExpires)
	}
	return strings.Join(parts, " · "), expiry
}

func shortGrantID(id string) string {
	const prefix = "gr_"
	if rest, ok := strings.CutPrefix(id, prefix); ok && len(rest) > 8 {
		return prefix + rest[:8]
	}
	if len(id) > 12 {
		return id[:12]
	}
	return id
}

func grantItemLabel(row permissionRow, grantID string, unavailable, showRepoID bool) string {
	if unavailable {
		if sid := shortGrantID(grantID); sid != "" {
			return fmt.Sprintf("%s (%s)", row.Action, sid)
		}
		return row.Action
	}
	target := row.Target
	if target != "" && showRepoID && row.RepoID > 0 {
		target += fmt.Sprintf(" (ID %d)", row.RepoID)
	}
	if target != "" {
		return row.Action + " " + target
	}
	return row.Action
}

func grantRevokeLabel(agentName string, items []string) string {
	if len(items) == 1 {
		return fmt.Sprintf("Revoke %s for %s", items[0], agentName)
	}
	return fmt.Sprintf("Revoke grant: %s for %s", strings.Join(items, ", "), agentName)
}

func grantRevokeText(items int) string {
	if items > 1 {
		return "Revoke Grant"
	}
	return "Revoke"
}

func (h *Handler) renderSessions(w http.ResponseWriter, r *http.Request, sess *uiSession) {
	snap, err := h.svc.StatusSnapshot(h.actorCtx(r, sess))
	if err != nil {
		if errors.Is(err, credservice.ErrLocked) && h.svc.HasUnlock() {
			h.renderUnlock(w, r, sess, http.StatusOK, "")
			return
		}
		h.renderError(w, r, sess, http.StatusServiceUnavailable, "Active agents are temporarily unavailable. Reload the page to try again.")
		return
	}
	page, ok := h.authPage(w, r, sess, "Active Agents")
	if !ok {
		return
	}
	page.Navigation = "agents"
	page.Script = swipeRevokeAssetURL
	data := sessionsViewData{pageData: page, Snapshot: snap, CanRevokeAll: h.svc.CanRevokeAll(sess.sub, sess.groups)}
	var allPairs []credservice.ApprovePairView
	for _, identity := range snap.Sessions {
		for _, grant := range identity.Grants {
			allPairs = append(allPairs, grant.ReviewPairs...)
		}
	}
	colliding := collidingRepoNames(allPairs)
	for agentIdx, identity := range snap.Sessions {
		inputs := make([]permissionInput, 0, len(identity.Grants))
		var keys []capabilityGroupKey
		itemIdx := 0
		for _, grant := range identity.Grants {
			groupKey := capabilityGroupKey{Ref: grant.Capability, DefID: grant.CapabilityDefID}
			term := grantTerm{Lifetime: grantLifetime(grant.Lifetime, grant.AccessDuration, grant.Refreshable, grant.MaxLifetime)}
			if !grant.ExpiresAt.IsZero() {
				term.ExpiresAt = displayDate(grant.ExpiresAt)
			}
			if grant.Refreshable && grant.Deadline.After(grant.ExpiresAt) {
				term.EndsBy = displayDate(grant.Deadline)
			}
			autoConf := ""
			if grant.AutoConfidence != nil {
				autoConf = fmt.Sprintf("%.2f", *grant.AutoConfidence)
			}
			baseAction := grantAction{
				AuthorityID:    identity.ID,
				GrantID:        grant.ID,
				CanRevoke:      data.CanRevokeAll || grant.OwnedByActor,
				Approver:       grant.ApprovedBy,
				ApproverName:   sess.displayNameFor(grant.ApprovedBy),
				AutoApproved:   grant.AutoApproved,
				AutoIntentID:   grant.AutoIntentID,
				AutoDecider:    grant.AutoDecider,
				AutoModel:      grant.AutoModel,
				AutoConfidence: autoConf,
			}
			if !grant.LastUsedAt.IsZero() {
				baseAction.LastUsedAt = displayDate(grant.LastUsedAt)
			}
			if len(grant.ReviewPairs) == 0 {
				action := baseAction
				row := permissionRow{
					IconKind:    "generic",
					Action:      "Permission Details Unavailable",
					Term:        term,
					Unavailable: true,
				}
				action.RevokeLabel = grantRevokeLabel(identity.Identity.Name, []string{
					grantItemLabel(row, grant.ID, true, false),
				})
				action.RevokeText = grantRevokeText(1)
				row.Grant = &action
				inputs = append(inputs, permissionInput{Row: row})
				keys = append(keys, groupKey)
				itemIdx++
				continue
			}
			grantInputs := make([]permissionInput, 0, len(grant.ReviewPairs))
			itemLabels := make([]string, 0, len(grant.ReviewPairs))
			for _, pv := range grant.ReviewPairs {
				row, ok := reviewPermission(pv)
				if !ok {
					row.IconKind = "generic"
					row.Action = "Permission Details Unavailable"
					row.Unavailable = true
					pv.Pair.Permission = ""
				}
				row.HideVerifiedID = true
				if row.Raw {
					row.WarningTipID = fmt.Sprintf("unsafe-tip-%d-%d", agentIdx, itemIdx)
				} else if row.GitHubToken {
					row.WarningTipID = fmt.Sprintf("github-token-tip-%d-%d", agentIdx, itemIdx)
				}
				row.Term = term
				_, repoName := repoGroupKeyAndName(pv)
				showRepoID := ok && githubpolicy.IsPermission(pv.Pair.Permission) && pv.RepoID > 0 && colliding[strings.ToLower(repoName)]
				itemLabels = append(itemLabels, grantItemLabel(row, grant.ID, !ok, showRepoID))
				grantInputs = append(grantInputs, permissionInput{PairView: pv, Row: row})
				itemIdx++
			}
			revokeLabel := grantRevokeLabel(identity.Identity.Name, itemLabels)
			for i := range grantInputs {
				action := baseAction
				action.RevokeLabel = revokeLabel
				action.RevokeText = grantRevokeText(len(itemLabels))
				grantInputs[i].Row.Grant = &action
			}
			inputs = append(inputs, grantInputs...)
			for range grantInputs {
				keys = append(keys, groupKey)
			}
		}
		groups, grouped, rest := splitCapabilityInputs(inputs, keys)
		sharedTerm, sharedApprover := sharedTermAndApprover(inputs)
		entries, ok := buildPermissionEntriesWith(rest, colliding, sharedTerm, sharedApprover)
		if !ok {
			entries = plainEntries(rest)
		}
		var capabilityGroups []capabilityGroupView
		for _, key := range groups {
			groupInputs := grouped[key]
			access := sessionCapability(identity, key, groupInputs)
			description := access.Description
			if description == "" {
				for _, in := range groupInputs {
					if in.PairView.CapabilityDescription != "" {
						description = in.PairView.CapabilityDescription
						break
					}
				}
			}
			list := permissionListView{SharedTerm: sharedTerm, SharedApprover: sharedApprover, CSRFToken: page.CSRFToken}
			group, ok := buildCapabilityGroup(key.Ref, description, groupInputs, colliding, list)
			if !ok {
				group = capabilityGroupView{Name: key.Ref.Name, Target: key.Ref.Target, Description: description, List: list}
				group.List.Entries, group.List.CardClass = plainEntries(groupInputs), "capability-pairs"
			}
			group.Partial = access.Partial
			for _, pair := range access.Pairs {
				if !pair.Live {
					group.Ended = append(group.Ended, strings.TrimSpace(pair.Permission+" "+pair.Target))
				}
			}
			if access.ExpiresAt != nil {
				group.Term = "Expires " + displayDate(*access.ExpiresAt)
			}
			capabilityGroups = append(capabilityGroups, group)
		}
		summary, expirySummary := agentSummaryParts(identity, entries, capabilityGroups)
		activeIntents := make([]activeIntentView, 0, len(identity.Intents))
		for _, it := range identity.Intents {
			activeIntents = append(activeIntents, activeIntentView{
				AuthorityID:     identity.ID,
				ID:              it.ID,
				Text:            it.Text,
				Scope:           slices.Clone(it.Scope),
				Lifetime:        it.Lifetime,
				ApprovedBy:      it.ApprovedBy,
				ExpiresAt:       displayDate(it.ExpiresAt),
				CachedDecisions: it.CachedDecisions,
				CanManage:       data.CanRevokeAll || it.OwnedByActor,
			})
		}
		agent := activeAgent{
			SessionView:   identity,
			Summary:       summary,
			ExpirySummary: expirySummary,
			RiskMarkers:   agentRiskMarkers(inputs),
			ActiveIntents: activeIntents,
			Permissions: permissionListView{
				Capabilities:   capabilityGroups,
				Entries:        entries,
				SharedTerm:     sharedTerm,
				SharedApprover: sharedApprover,
				CSRFToken:      page.CSRFToken,
				CardClass:      "permissions agent-permissions",
			},
		}
		data.Agents = append(data.Agents, agent)
	}
	renderPage(w, http.StatusOK, h.sessionsTmpl, data)
}

type logViewData struct {
	pageData
	Logs []logEntryView
}

type logEntryView struct {
	auditlog.Entry
	Attrs []logAttrView
}

// logAttrView is one /log attribute. Person marks attributes naming a UI
// user; Name then holds their display name when known and Value stays the
// principal.
type logAttrView struct {
	auditlog.Attr
	Person bool
	Name   string
}

// personLogAttrs are /log attributes whose value is a UI user's principal.
var personLogAttrs = map[string]bool{"sub": true, "actor": true}

func (s *uiSession) displayNameFor(principal string) string {
	if s != nil && principal == s.sub && s.display != "" && s.display != s.sub {
		return s.display
	}
	return ""
}

func logViews(sess *uiSession, entries []auditlog.Entry) []logEntryView {
	views := make([]logEntryView, 0, len(entries))
	for _, e := range entries {
		v := logEntryView{Entry: e, Attrs: make([]logAttrView, 0, len(e.Attrs))}
		for _, a := range e.Attrs {
			av := logAttrView{Attr: a}
			if personLogAttrs[a.Key] {
				av.Person = true
				av.Name = sess.displayNameFor(a.Value)
			}
			v.Attrs = append(v.Attrs, av)
		}
		views = append(views, v)
	}
	return views
}

func (h *Handler) renderLog(w http.ResponseWriter, r *http.Request, sess *uiSession) {
	if h.svc.IsLocked() {
		h.renderUnlock(w, r, sess, http.StatusOK, "")
		return
	}
	page, ok := h.authPage(w, r, sess, "Audit Log")
	if !ok {
		return
	}
	page.Navigation = "log"
	var logs []auditlog.Entry
	if h.uiLog != nil {
		logs = h.uiLog.Snapshot()
		slices.Reverse(logs)
	} else if h.log != nil {
		logs = filterLogForUI(h.log.Tail())
		slices.Reverse(logs)
	}
	renderPage(w, http.StatusOK, h.logTmpl, logViewData{pageData: page, Logs: logViews(sess, logs)})
}
