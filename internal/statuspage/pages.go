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
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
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
		Title: title, Instance: h.displayInstance(r), Actor: sess.sub, CSRFToken: token,
		CanViewSessions: !h.svc.IsLocked() && h.svc.CanViewSessions(sess.sub, sess.groups),
	}
}

func (h *Handler) displayInstance(r *http.Request) string {
	if h.instance != "" {
		return h.instance
	}
	return h.displayHost(r)
}

func (h *Handler) renderError(w http.ResponseWriter, r *http.Request, sess *uiSession, status int, message string) {
	title := "Action unavailable"
	switch status {
	case http.StatusForbidden:
		title = "Access denied"
		if message == messageFormExpired {
			title = "Form expired"
		}
	case http.StatusUnauthorized:
		title = "Sign in required"
	case http.StatusNotFound:
		title = "Page not found"
	}
	page := pageData{Title: title, Instance: h.displayInstance(r)}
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
		h.renderError(w, r, sess, http.StatusForbidden, messageFormExpired)
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	if err := r.ParseForm(); err != nil {
		h.renderError(w, r, sess, http.StatusBadRequest, messageInvalidForm)
		return false
	}
	if !h.verifySessionCSRFToken(sess, r.PostForm.Get("csrf_token")) {
		h.renderError(w, r, sess, http.StatusForbidden, messageFormExpired)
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
	if label == "" || label == "default" {
		switch {
		case duration%time.Hour == 0:
			label = fmt.Sprintf("%dh", duration/time.Hour)
		case duration%time.Minute == 0:
			label = fmt.Sprintf("%dm", duration/time.Minute)
		default:
			label = duration.String()
		}
	}
	if refresh {
		return lifetimeView{label + " idle", "warning", "Extends on use."}
	}
	return lifetimeView{Label: label + " fixed"}
}

type permissionRow struct {
	Action        string
	Target        string
	EscapedTarget string
	Dangerous     bool
	NotAuthorized bool
	Unverified    bool
	RepoID        int64
	IPRestricted  bool
	AllowedIPs    string
	ReportedIP    string
	Scoped        bool
	Scope         []string
	Extension     bool
	Lifetime      lifetimeView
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
	"token:use":                 "API secret",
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
			case "sftp":
				return "SSH SFTP as " + account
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
	AllAllowed  bool
	AllVerified bool
	Notice      string
	NoticeClass string
	CanDecide   bool
}

func (h *Handler) approvalView(w http.ResponseWriter, r *http.Request, sess *uiSession, id string) (*credservice.ApprovePageView, bool) {
	view, err := h.svc.ApprovePageView(r.Context(), id)
	switch {
	case errors.Is(err, credservice.ErrRequestNotFound):
		h.renderError(w, r, sess, http.StatusNotFound, "This access request was not found. Ask the agent to send a new request if access is still needed.")
	case err != nil || view == nil:
		h.renderError(w, r, sess, http.StatusServiceUnavailable, approvalDetailsMissing)
	default:
		return view, true
	}
	return nil, false
}

func (h *Handler) reviewRows(sess *uiSession, view *credservice.ApprovePageView, repoCheckFailed bool) (approveViewData, string) {
	data := approveViewData{View: view, AllAllowed: true, AllVerified: true}
	identity := view.Identity
	if len(view.Pairs) == 0 || !slices.EqualFunc(view.PairViews, view.Pairs, func(p credservice.ApprovePairView, pair grants.Pair) bool {
		return p.Pair == pair && (p.Lifetime == "never" || p.AccessDuration > 0)
	}) || (view.State == credservice.RequestPending &&
		(view.Terms == "" || identity.Name == "" || identity.Client == "" || identity.Fingerprint == "" ||
			identity.KeyType == "" || identity.EnrolledAt.IsZero() || identity.CertificateExpires.IsZero())) {
		return data, approvalDetailsMissing
	}
	for _, pv := range view.PairViews {
		allowed := h.svc.CanApprovePair(sess.sub, sess.groups, pv.Pair)
		repoName := ""
		if allowed {
			repoName = pv.RepoFullName
		}
		row, ok := newPermissionRow(pv.Pair, repoName, pv.Scope)
		if !ok {
			return data, approvalTargetError
		}
		row.Lifetime = grantLifetime(pv.Lifetime, pv.AccessDuration, pv.Refresh)
		row.Extension = pv.Extension
		row.NotAuthorized = !allowed
		row.IPRestricted = pv.AWSIPLocked
		if allowed {
			row.RepoID = pv.RepoID
			row.Unverified = githubpolicy.IsPermission(pv.Pair.Permission) && (pv.RepoID <= 0 || repoName == "" || repoCheckFailed)
			row.AllowedIPs = strings.Join(pv.AWSSourceIPs, ", ")
			row.ReportedIP = pv.AWSSourceIP
		}
		data.AllAllowed = data.AllAllowed && allowed
		data.AllVerified = data.AllVerified && !row.Unverified
		data.Rows = append(data.Rows, row)
	}
	data.CanDecide = view.State == credservice.RequestPending && data.AllAllowed
	return data, ""
}

func (h *Handler) routeApprove(w http.ResponseWriter, r *http.Request, sess *uiSession) {
	path := strings.TrimPrefix(r.URL.Path, "/approve/")
	id, action, hasAction := strings.Cut(path, "/")
	if id == "" || (hasAction && action != "continue" && action != "decline") {
		h.renderError(w, r, sess, http.StatusNotFound, messageNotFound)
		return
	}
	if !hasAction && r.Method == http.MethodGet {
		h.renderApprove(w, r, sess, id, http.StatusOK, "", "", false)
		return
	}
	if !hasAction || r.Method != http.MethodPost {
		h.renderError(w, r, sess, http.StatusMethodNotAllowed, messageMethod)
		return
	}
	if !h.readActionForm(w, r, sess, 4096) {
		return
	}

	view, ok := h.approvalView(w, r, sess, id)
	if !ok {
		return
	}
	data, problem := h.reviewRows(sess, view, false)
	switch {
	case problem != "":
		h.renderError(w, r, sess, http.StatusServiceUnavailable, problem)
		return
	case !data.AllAllowed:
		h.writeReview(w, r, sess, http.StatusForbidden, data)
		return
	case !data.CanDecide:
		h.writeReview(w, r, sess, http.StatusConflict, data)
		return
	case action == "continue" && !data.AllVerified:
		h.writeReview(w, r, sess, http.StatusConflict, data)
		return
	}

	ctx := h.actorCtx(r, sess)
	var err error
	if action == "continue" {
		ctx = credservice.WithApprovalTerms(ctx, r.PostForm.Get("approval_terms"))
		_, err = h.svc.ApproveRequest(ctx, id, sess.sub, sess.groups)
	} else {
		err = h.svc.DeclineRequest(ctx, id, sess.sub, sess.groups)
	}
	switch {
	case err == nil:
		h.renderApprove(w, r, sess, id, http.StatusOK, "", "", false)
	case errors.Is(err, credservice.ErrApprovalTermsChanged):
		h.renderApprove(w, r, sess, id, http.StatusConflict, approvalTermsChanged, "warning", false)
	case errors.Is(err, credservice.ErrRepositoryIdentity):
		h.renderApprove(w, r, sess, id, http.StatusConflict, "", "", true)
	case errors.Is(err, credservice.ErrRequestNotPending), errors.Is(err, credservice.ErrInvalidSession):
		h.renderApprove(w, r, sess, id, http.StatusConflict, "", "", false)
	case errors.Is(err, credservice.ErrNotAuthorized):
		h.renderError(w, r, sess, http.StatusForbidden, "Your account cannot decide this request.")
	case errors.Is(err, credservice.ErrRequestNotFound):
		h.renderError(w, r, sess, http.StatusNotFound, messageNotFound)
	default:
		h.renderApprove(w, r, sess, id, http.StatusServiceUnavailable, "The gateway could not save your decision. Review the request and try again.", "danger", false)
	}
}

func (h *Handler) renderApprove(w http.ResponseWriter, r *http.Request, sess *uiSession, id string, status int, notice, class string, repoCheckFailed bool) {
	view, ok := h.approvalView(w, r, sess, id)
	if !ok {
		return
	}
	data, problem := h.reviewRows(sess, view, repoCheckFailed)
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
	credservice.GrantView
	Rows     []permissionRow
	Duration lifetimeView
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
	for _, identity := range snap.Sessions {
		if len(identity.Grants) == 0 {
			continue
		}
		agent := activeAgent{SessionView: identity}
		for _, grant := range identity.Grants {
			entry := sessionGrant{GrantView: grant, Duration: grantLifetime(grant.Lifetime, grant.AccessDuration, grant.Refreshable)}
			for _, pair := range grant.Pairs {
				row, ok := newPermissionRow(pair, "", grant.Scope)
				if !ok {
					row.Action = "Permission details unavailable"
				}
				row.ReportedIP = grant.SourceIP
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
	Logs []auditlog.Entry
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
	if h.log != nil {
		logs = filterLogForUI(h.log.Tail())
		slices.Reverse(logs)
	}
	renderPage(w, http.StatusOK, h.logTmpl, logViewData{pageData: page, Logs: logs})
}
