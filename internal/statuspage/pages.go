package statuspage

import (
	"bytes"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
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
	messageUnavailable     = "The gateway could not complete the request. Try again."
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
	h.renderErrorWithTitle(w, r, sess, http.StatusForbidden, "Form expired", messageFormExpired)
}

func (h *Handler) renderError(w http.ResponseWriter, r *http.Request, sess *uiSession, status int, message string) {
	title := "Action unavailable"
	switch status {
	case http.StatusForbidden:
		title = "Access denied"
	case http.StatusUnauthorized:
		title = "Sign in required"
	case http.StatusNotFound:
		title = "Page not found"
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
		_, _ = w.Write([]byte("<!doctype html><html lang=\"en\"><title>Gateway</title><h1>Page unavailable</h1><p>Reload the page to try again.</p></html>"))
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

func grantLifetime(label string, duration time.Duration, refresh bool) lifetimeView {
	if label == "never" {
		return lifetimeView{"No expiry", "danger", "Ends on revocation, restart, or loss of enrollment access."}
	}
	if duration <= 0 {
		return lifetimeView{Label: "Lifetime unavailable"}
	}
	switch {
	case duration%(24*time.Hour) == 0:
		label = fmt.Sprintf("%dd", duration/(24*time.Hour))
	case duration%time.Hour == 0:
		label = fmt.Sprintf("%dh", duration/time.Hour)
	case duration%time.Minute == 0:
		label = fmt.Sprintf("%dm", duration/time.Minute)
	default:
		label = duration.String()
	}
	if refresh {
		return lifetimeView{Label: label + " idle", Note: "Extends on use."}
	}
	return lifetimeView{Label: label + " fixed"}
}

type permissionRow struct {
	EvidenceKind         string
	CloudflareResource   string
	Action               string
	Target               string
	EscapedTarget        string
	Dangerous            bool
	DefaultBranch        bool
	Unverified           bool
	RepoID               int64
	IPRestricted         bool
	AllowedIPs           string
	ReportedIP           string
	Raw                  bool
	RawDeliverable       bool
	MaxRedemptions       int
	RemainingRedemptions *int
	Scoped               bool
	Scope                []string
	Extension            bool
	Lifetime             lifetimeView
}

var permissionActions = map[string]string{
	"github:read":               "GitHub read",
	"github:write":              "GitHub write",
	"github:pr":                 "GitHub pull requests",
	"github:comment":            "GitHub comments",
	"github:merge":              "GitHub merge",
	"github:ci-rerun":           "GitHub rerun workflows",
	"github:issue":              "GitHub issues",
	"aws:assume":                "AWS role",
	"hcloud:read":               "Hetzner Cloud read",
	"hcloud:write":              "Hetzner Cloud write",
	"hcloud:dangerous":          "Hetzner Cloud dangerous actions",
	"hcloud:dns":                "Hetzner Cloud DNS",
	"hetzner:storage:read":      "Hetzner Storage read",
	"hetzner:storage:write":     "Hetzner Storage write",
	"hetzner:storage:dangerous": "Hetzner Storage dangerous actions",
	secretpolicy.PermTokenUse:   "API secret",
	secretpolicy.PermTokenRaw:   "Raw secret",
	"sign:commit":               "Sign commits",
}

func permissionAction(permission string) string {
	if action := permissionActions[permission]; action != "" {
		return action
	}
	if scope, ok := strings.CutPrefix(permission, cloudflare.PermissionPrefix); ok && scope != "" {
		return "Cloudflare (" + scope + ")"
	}
	if strings.HasPrefix(permission, sshpolicy.PermissionPrefix) {
		box, account, mode, err := sshpolicy.ParsePermission(permission, nil)
		if err == nil && box != "" {
			switch mode {
			case "exec":
				return "SSH exec as " + account
			default:
				return "SSH as " + account
			}
		}
	}
	return ""
}

func newPermissionRow(pair grants.Pair, repoName string, scope []grants.Pair) (permissionRow, bool) {
	row := permissionRow{
		Action: permissionAction(pair.Permission), Target: pair.Target.String(),
		Dangerous: pair.Permission == "hcloud:dangerous" || pair.Permission == "hetzner:storage:dangerous",
		Scoped:    scope != nil,
	}
	if row.Action == "" || pair.Target.Kind < grants.TargetNone || pair.Target.Kind >= grantval.TargetKindCount ||
		(pair.Target.Kind == grants.TargetNone && pair.Permission != sshpolicy.PermSignCommit) ||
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

type approveViewData struct {
	pageData
	View        *credservice.ApprovePageView
	Rows        []permissionRow
	AllVerified bool
	Notice      string
	NoticeClass string
	CanDecide   bool
}

func (h *Handler) approvalView(w http.ResponseWriter, r *http.Request, sess *uiSession, id, expectedNonce string) (*credservice.ApprovePageView, bool) {
	ctx := h.actorCtx(r, sess)
	if expectedNonce != "" {
		ctx = credservice.WithRequestNonce(ctx, expectedNonce)
	}
	view, err := h.svc.ReviewRequest(ctx, id, sess.sub, sess.groups)
	switch {
	case errors.Is(err, credservice.ErrRequestReplaced):
		// The form was for an earlier request; never show the new one in its place.
		http.Redirect(w, r, "/", http.StatusSeeOther)
	case errors.Is(err, credservice.ErrNotAuthorized):
		h.renderError(w, r, sess, http.StatusForbidden, "Your account cannot review this request.")
	case errors.Is(err, credservice.ErrRequestNotFound):
		h.renderError(w, r, sess, http.StatusNotFound, "This access request was not found. Ask the agent to send a new request if access is still needed.")
	case err != nil || view == nil:
		h.renderError(w, r, sess, http.StatusServiceUnavailable, approvalDetailsMissing)
	case expectedNonce != "" && view.RequestNonce != "" && view.RequestNonce != expectedNonce:
		http.Redirect(w, r, "/", http.StatusSeeOther)
	default:
		return view, true
	}
	return nil, false
}

func reviewRows(view *credservice.ApprovePageView, failed *credservice.ApprovalEvidenceError) (approveViewData, string) {
	data := approveViewData{View: view, AllVerified: true}
	identity := view.Identity
	if len(view.Pairs) == 0 || !slices.EqualFunc(view.PairViews, view.Pairs, func(p credservice.ApprovePairView, pair grants.Pair) bool {
		return p.Pair == pair && (p.Lifetime == "never" || p.AccessDuration > 0)
	}) || (view.State == credservice.RequestPending &&
		(view.Terms == "" || view.RequestNonce == "" || identity.Name == "" || identity.Client == "" || identity.Fingerprint == "" ||
			identity.KeyType == "" || identity.EnrolledAt.IsZero() || identity.CertificateExpires.IsZero())) {
		return data, approvalDetailsMissing
	}
	for _, pv := range view.PairViews {
		row, ok := reviewPermission(pv)
		if !ok {
			return data, approvalTargetError
		}
		row.Lifetime = grantLifetime(pv.Lifetime, pv.AccessDuration, pv.Refresh)
		row.Extension = pv.Extension
		row.Unverified = row.Unverified || (failed != nil && failed.Matches(pv.Pair))
		data.AllVerified = data.AllVerified && !row.Unverified
		data.Rows = append(data.Rows, row)
	}
	data.CanDecide = view.State == credservice.RequestPending
	return data, ""
}

func reviewPermission(pv credservice.ApprovePairView) (permissionRow, bool) {
	row, ok := newPermissionRow(pv.Pair, pv.RepoFullName, pv.Scope)
	if pv.OutsideAgentPrefix {
		row.Dangerous = true
	}
	row.DefaultBranch = pv.DefaultBranch
	row.IPRestricted = pv.AWSIPLocked
	row.AllowedIPs = strings.Join(pv.AWSSourceIPs, ", ")
	row.ReportedIP = pv.AWSSourceIP
	row.Raw = pv.Pair.Permission == secretpolicy.PermTokenRaw
	row.RawDeliverable = pv.RawDeliverable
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
	if !hasAction && r.Method == http.MethodGet {
		h.renderApprove(w, r, sess, id, "", http.StatusOK, "", "", nil)
		return
	}
	if !hasAction || r.Method != http.MethodPost {
		h.renderError(w, r, sess, http.StatusMethodNotAllowed, messageMethod)
		return
	}
	if !h.readActionForm(w, r, sess, 4096) {
		return
	}

	submittedNonce := r.PostForm.Get("request_nonce")
	view, ok := h.approvalView(w, r, sess, id, submittedNonce)
	if !ok {
		return
	}
	if view.RequestNonce != "" && submittedNonce != view.RequestNonce {
		// The form was for an earlier request; never show the new one in its place.
		http.Redirect(w, r, "/", http.StatusSeeOther)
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

	ctx := credservice.WithRequestNonce(h.actorCtx(r, sess), submittedNonce)
	var err error
	if action == "continue" {
		ctx = credservice.WithApprovalTerms(ctx, r.PostForm.Get("approval_terms"))
		_, err = h.svc.ApproveRequest(ctx, id, sess.sub, sess.groups)
	} else {
		err = h.svc.DeclineRequest(ctx, id, sess.sub, sess.groups)
	}
	var failed *credservice.ApprovalEvidenceError
	switch {
	case err == nil:
		h.renderApprove(w, r, sess, id, submittedNonce, http.StatusOK, "", "", nil)
	case errors.As(err, &failed):
		h.renderApprove(w, r, sess, id, submittedNonce, http.StatusConflict, "", "", failed)
	case errors.Is(err, credservice.ErrRequestReplaced):
		// The form was for an earlier request; never show the new one in its place.
		http.Redirect(w, r, "/", http.StatusSeeOther)
	case errors.Is(err, credservice.ErrApprovalTermsChanged):
		h.renderApprove(w, r, sess, id, submittedNonce, http.StatusConflict, approvalTermsChanged, "warning", nil)
	case errors.Is(err, credservice.ErrRequestNotPending), errors.Is(err, credservice.ErrInvalidSession):
		h.renderApprove(w, r, sess, id, submittedNonce, http.StatusConflict, "", "", nil)
	case errors.Is(err, credservice.ErrNotAuthorized):
		h.renderError(w, r, sess, http.StatusForbidden, "Your account cannot review this request.")
	case errors.Is(err, credservice.ErrRequestNotFound):
		h.renderError(w, r, sess, http.StatusNotFound, messageNotFound)
	default:
		h.renderApprove(w, r, sess, id, submittedNonce, http.StatusServiceUnavailable, "The gateway could not save your decision. Review the request and try again.", "danger", nil)
	}
}

func (h *Handler) renderApprove(w http.ResponseWriter, r *http.Request, sess *uiSession, id, expectedNonce string, status int, notice, class string, failed *credservice.ApprovalEvidenceError) {
	view, ok := h.approvalView(w, r, sess, id, expectedNonce)
	if !ok {
		return
	}
	data, problem := reviewRows(view, failed)
	if problem != "" {
		h.renderError(w, r, sess, http.StatusServiceUnavailable, problem)
		return
	}
	data.Notice, data.NoticeClass = notice, class
	h.writeReview(w, r, sess, status, data)
}

func (h *Handler) writeReview(w http.ResponseWriter, r *http.Request, sess *uiSession, status int, data approveViewData) {
	var title string
	switch data.View.State {
	case credservice.RequestPending:
		title = "Approve access"
	case credservice.RequestApproved:
		title = "Access approved"
	case credservice.RequestDeclined:
		title = "Request declined"
	case credservice.RequestExpired:
		title = "Request expired"
	case credservice.RequestCanceled:
		title = "Request canceled"
	default:
		h.renderError(w, r, sess, http.StatusServiceUnavailable, approvalDetailsMissing)
		return
	}
	page, ok := h.authPage(w, r, sess, title)
	if ok {
		data.pageData = page
		renderPage(w, status, h.approveTmpl, data)
	}
}

type sessionGrant struct {
	Ordinal int
	credservice.GrantView
	ApproverName string
	Rows         []permissionRow
	Duration     lifetimeView
}

type activeAgent struct {
	credservice.SessionView
	Grants []sessionGrant
}

type sessionsViewData struct {
	pageData
	Snapshot     *credservice.StatusSnapshot
	Agents       []activeAgent
	CanRevokeAll bool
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
	data := sessionsViewData{pageData: page, Snapshot: snap, CanRevokeAll: h.svc.CanRevokeAll(sess.sub, sess.groups)}
	names := h.nameDirectory()
	for _, identity := range snap.Sessions {
		agent := activeAgent{SessionView: identity}
		for i, grant := range identity.Grants {
			entry := sessionGrant{Ordinal: i + 1, GrantView: grant, ApproverName: names[grant.ApprovedBy], Duration: grantLifetime(grant.Lifetime, grant.AccessDuration, grant.Refreshable)}
			for _, pair := range grant.ReviewPairs {
				row, ok := reviewPermission(pair)
				if !ok {
					row.Action = "Permission details unavailable"
				}
				entry.Rows = append(entry.Rows, row)
			}
			agent.Grants = append(agent.Grants, entry)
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

func (h *Handler) logViews(entries []auditlog.Entry) []logEntryView {
	names := h.nameDirectory()
	views := make([]logEntryView, 0, len(entries))
	for _, e := range entries {
		v := logEntryView{Entry: e, Attrs: make([]logAttrView, 0, len(e.Attrs))}
		for _, a := range e.Attrs {
			av := logAttrView{Attr: a}
			if personLogAttrs[a.Key] {
				av.Person = true
				av.Name = names[a.Value]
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
	renderPage(w, http.StatusOK, h.logTmpl, logViewData{pageData: page, Logs: h.logViews(logs)})
}
