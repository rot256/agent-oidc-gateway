package statuspage

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/namestore"
)

type operatorService interface {
	CanReviewIntent(string, []string, credservice.IntentView) bool
	OperatorInfo(agent, client string) credservice.OperatorInfo
	ManageOperator(context.Context, string, []string, string, string, string) error
}

type agentLabel struct {
	ID, Name, CSRFToken, Next string
	Editable                  bool
}

func (h *Handler) label(id string, page pageData, edit bool) agentLabel {
	a := agentLabel{ID: id, CSRFToken: page.CSRFToken, Next: page.NextPath, Editable: edit}
	if op, ok := h.svc.(operatorService); ok {
		a.Name = op.OperatorInfo(id, "").Label
	}
	return a
}

type clientGroup struct {
	Name string
	credservice.OperatorInfo
	Agents []*activeAgent
	Count  int
}

func (h *Handler) clientGroups(snap *credservice.StatusSnapshot, agents []activeAgent) []*clientGroup {
	var groups []*clientGroup
	byName := map[string]*clientGroup{}
	group := func(name string) *clientGroup {
		if g := byName[name]; g != nil {
			return g
		}
		g := &clientGroup{Name: name}
		if op, ok := h.svc.(operatorService); ok {
			g.OperatorInfo = op.OperatorInfo("", name)
		}
		groups = append(groups, g)
		byName[name] = g
		return g
	}
	for _, client := range snap.Clients {
		group(client.Name)
	}
	byID := make(map[string]*activeAgent, len(agents))
	for i := range agents {
		a := &agents[i]
		byID[a.Identity.Name] = a
		group(a.Identity.Client).Count++
	}
	for i := range agents {
		a := &agents[i]
		// Only immutable enrollment links establish ancestry. Labels need
		// not be unique, and an inactive parent can be absent.
		if parent := byID[a.Parent]; a.Parent != "" && parent != nil && parent.Identity.Client == a.Identity.Client && parent.Identity.EnrolledAt.Before(a.Identity.EnrolledAt) {
			parent.Children = append(parent.Children, a)
		} else {
			g := group(a.Identity.Client)
			g.Agents = append(g.Agents, a)
		}
	}
	return groups
}

func (h *Handler) handleOperator(w http.ResponseWriter, r *http.Request, sess *uiSession) {
	if r.Method != http.MethodPost {
		h.renderError(w, r, sess, http.StatusMethodNotAllowed, messageMethod)
		return
	}
	if !h.svc.CanRevokeAll(sess.sub, sess.groups) {
		h.renderError(w, r, sess, http.StatusForbidden, messageForbidden)
		return
	}
	if !h.readActionForm(w, r, sess, 4096) {
		return
	}
	op, ok := h.svc.(operatorService)
	if !ok {
		h.renderError(w, r, sess, http.StatusServiceUnavailable, messageUnavailable)
		return
	}
	action, target, next := "revoke", r.PostForm.Get("client"), "/"
	switch r.URL.Path {
	case "/agents/delete":
		action, target = "delete", r.PostForm.Get("agent_id")
	case "/agents/name":
		action, target, next = "rename", r.PostForm.Get("agent_id"), h.sanitizeNextPath(r.PostForm.Get("next"))
		if !r.PostForm.Has("name") {
			h.renderError(w, r, sess, http.StatusBadRequest, messageInvalidForm)
			return
		}
	case "/clients/block":
		action = "block"
	case "/clients/unblock":
		action = "unblock"
	}
	err := op.ManageOperator(h.actorCtx(r, sess), sess.sub, sess.groups, action, target, r.PostForm.Get("name"))
	switch {
	case err == nil:
		if action == "rename" && r.PostForm.Get("inline") == "1" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		http.Redirect(w, r, next, http.StatusSeeOther)
	case errors.Is(err, credservice.ErrNotAuthorized):
		h.renderError(w, r, sess, http.StatusForbidden, messageForbidden)
	case errors.Is(err, credservice.ErrApproverSessionEnded):
		h.rejectUnauthenticated(w, r)
	case errors.Is(err, namestore.ErrInvalidLabel):
		h.renderError(w, r, sess, http.StatusBadRequest, "Use up to 64 printable characters. An agent ID cannot be used as another agent’s name.")
	case errors.Is(err, namestore.ErrUnknownRecord):
		h.renderError(w, r, sess, http.StatusNotFound, messageNotFound)
	default:
		h.renderError(w, r, sess, http.StatusServiceUnavailable, messageUnavailable)
	}
}

const themeCookie = "__Host-baxter-theme"

func theme(r *http.Request) string {
	if c, err := r.Cookie(themeCookie); err == nil && (c.Value == "light" || c.Value == "dark") {
		return c.Value
	}
	return "auto"
}

func (h *Handler) handleTheme(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, messageMethod, http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if !h.verifyOrigin(r) || r.ParseForm() != nil {
		http.Error(w, messageInvalidForm, http.StatusForbidden)
		return
	}
	mode := r.PostForm.Get("theme")
	if mode != "light" && mode != "dark" && mode != "auto" {
		http.Error(w, messageInvalidForm, http.StatusBadRequest)
		return
	}
	next := h.sanitizeNextPath(r.PostForm.Get("next"))
	token := r.PostForm.Get("csrf_token")
	if r.PostForm.Has("login") {
		if !h.verifyLoginCSRFToken(w, r, token) {
			http.Error(w, messageInvalidForm, http.StatusForbidden)
			return
		}
		next = "/login?next=" + next
	} else if sess, ok := h.authenticatedSession(r); !ok || !h.verifySessionCSRFToken(sess, token) {
		http.Error(w, messageInvalidForm, http.StatusForbidden)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: themeCookie, Value: mode, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: 31536000})
	http.Redirect(w, r, next, http.StatusSeeOther)
}

func (v logEntryView) InjectionWarning() bool {
	return v.Message == "auto_decision" && entryAttr(v.Entry, "injection_probability") != ""
}
func (v logEntryView) Tone() string {
	if v.InjectionWarning() {
		return "warning-text"
	}
	switch v.Message {
	case "auto_decision":
		switch entryAttr(v.Entry, "decision") {
		case "approve", "approved":
			return "event-ok"
		case "deny", "denied":
			return "event-deny"
		}
	case "grant_approved", "intent_approved", "grant_auto_approved", "ui_login_succeeded":
		return "event-ok"
	}
	if v.Level == "ERROR" || strings.Contains(v.Message, "denied") {
		return "event-deny"
	}
	if v.Level == "WARN" {
		return "warning-text"
	}
	return ""
}

func (v *permissionListView) applyLabels(op operatorService) {
	for i := range v.Entries {
		row := v.Entries[i].Row
		if row != nil && row.StoredBy != "" {
			row.StoredLabel = op.OperatorInfo(row.StoredBy, "").Label
		}
	}
	for i := range v.Capabilities {
		v.Capabilities[i].List.applyLabels(op)
	}
}

func (v logEntryView) ServiceIcon() string {
	if v.InjectionWarning() {
		return ""
	}
	if kind := permissionIconKind(entryAttr(v.Entry, "permission")); kind != "generic" {
		return kind
	}
	service, _, _ := strings.Cut(v.Message, "_")
	switch service {
	case "github", "aws", "cloudflare", "ssh":
		return service
	case "hcloud":
		return "hetzner"
	default:
		return ""
	}
}

func (v logEntryView) IconPath() string {
	switch v.Tone() {
	case "event-ok":
		return "M4 12l5 5L20 6"
	case "event-deny":
		return "M6 6l12 12M6 18L18 6"
	case "warning-text":
		return "M12 3L2 20h20ZM12 9v4m0 3v.2"
	}
	switch {
	case strings.Contains(v.Message, "revoke"):
		return "M3 12a9 9 0 1 0 18 0a9 9 0 1 0-18 0M8 12h8"
	case strings.HasPrefix(v.Message, "agent_"):
		return "M8 7a4 4 0 1 0 8 0a4 4 0 1 0-8 0M4 21v-2a5 5 0 0 1 5-5h6a5 5 0 0 1 5 5v2"
	case strings.HasPrefix(v.Message, "config_"):
		return "M3 7h4m4 0h10M7 7a2 2 0 1 0 4 0a2 2 0 1 0-4 0M3 17h10m4 0h4M13 17a2 2 0 1 0 4 0a2 2 0 1 0-4 0"
	case strings.Contains(v.Message, "login"):
		return "M14 3h6v18h-6M3 12h12m-5-5 5 5-5 5"
	case strings.Contains(v.Message, "logout"):
		return "M10 3H4v18h6M9 12h12m-5-5 5 5-5 5"
	default:
		return "M3 12a9 9 0 1 0 18 0a9 9 0 1 0-18 0M12 7v5l3 2"
	}
}
