package statuspage

import (
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/rot256/agent-oidc-gateway/internal/config/cfgval"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
)

type storedViewData struct {
	pageData
	Snapshot  *credservice.StatusSnapshot
	Clients   []*clientGroup
	Tokenized []credservice.StoredSecretView
	CanDelete bool
}

func (h *Handler) renderStored(w http.ResponseWriter, r *http.Request, sess *uiSession) {
	views, err := h.svc.StoredSecrets(h.actorCtx(r, sess))
	if err != nil {
		if errors.Is(err, credservice.ErrLocked) && h.svc.HasUnlock() {
			h.renderUnlock(w, r, sess, http.StatusOK, "")
			return
		}
		h.renderError(w, r, sess, http.StatusServiceUnavailable, "Stored secrets are temporarily unavailable. Reload the page to try again.")
		return
	}
	page, ok := h.authPage(w, r, sess, "Credentials")
	if !ok {
		return
	}
	page.Navigation = "secrets"
	snap, err := h.svc.StatusSnapshot(h.actorCtx(r, sess))
	var clients []*clientGroup
	if err == nil && snap != nil {
		clients = h.clientGroups(snap, nil)
		copy := *snap
		copy.Credentials = slices.DeleteFunc(slices.Clone(snap.Credentials), func(row cfgval.CredentialSummary) bool {
			return strings.HasPrefix(row.Name, "secret:") || strings.HasPrefix(row.Name, "box:")
		})
		snap = &copy
	}
	renderPage(w, http.StatusOK, h.storedTmpl, storedViewData{
		Snapshot: snap, Clients: clients, pageData: page, Tokenized: views,
		CanDelete: h.svc.CanRevokeAll(sess.sub, sess.groups),
	})
}

// handleDeleteStored deletes one stored secret (ref set) or every secret an
// agent stored. The caller has checked gateway:revoke.
func (h *Handler) handleDeleteStored(w http.ResponseWriter, r *http.Request, sess *uiSession) {
	if r.Method != http.MethodPost {
		h.renderError(w, r, sess, http.StatusMethodNotAllowed, messageMethod)
		return
	}
	if !h.readActionForm(w, r, sess, 4096) {
		return
	}
	creatorID := r.PostForm.Get("creator_id")
	var id string
	if ref := r.PostForm.Get("ref"); ref != "" {
		var err error
		if id, err = secretpolicy.ParseStoredRef(ref); err != nil {
			h.renderError(w, r, sess, http.StatusBadRequest, "The form named no stored secret. Reload the page and try again.")
			return
		}
	}
	if creatorID == "" {
		h.renderError(w, r, sess, http.StatusBadRequest, "The form named no agent. Reload the page and try again.")
		return
	}
	if _, err := h.svc.DeleteStoredSecrets(h.actorCtx(r, sess), creatorID, id, sess.sub, sess.groups); err != nil {
		switch {
		case errors.Is(err, credservice.ErrApproverSessionEnded):
			h.rejectUnauthenticated(w, r)
		case errors.Is(err, credservice.ErrNotAuthorized):
			h.renderError(w, r, sess, http.StatusForbidden, "Your account cannot delete stored secrets.")
		default:
			h.renderError(w, r, sess, http.StatusInternalServerError, "Baxter could not delete the stored secret. Try again.")
		}
		return
	}
	if h.svc.CanViewSessions(sess.sub, sess.groups) {
		http.Redirect(w, r, "/secrets", http.StatusSeeOther)
		return
	}
	title, message := "Stored Secret Deleted", "The secret is deleted and every grant on it has ended."
	if id == "" {
		title, message = "Stored Secrets Deleted", "Every secret this agent stored is deleted and every grant on them has ended."
	}
	if page, ok := h.authPage(w, r, sess, title); ok {
		renderPage(w, http.StatusOK, h.errorTmpl, errorViewData{pageData: page, Message: message})
	}
}
