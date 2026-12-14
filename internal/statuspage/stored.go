package statuspage

import (
	"errors"
	"net/http"

	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
)

// storedOwnerView groups the stored secrets one agent stored.
type storedOwnerView struct {
	Agent     string
	Client    string
	CreatorID string
	Secrets   []storedSecretRow
}

type storedSecretRow struct {
	Ref         string
	StoredBy    string
	CreatorID   string
	Description string
	Stored      string
	LastUsed    string
	Size        string
	Grants      []storedGrantRow
}

type storedGrantRow struct {
	Agent  string
	Action string
	Term   string
}

type storedViewData struct {
	pageData
	Owners    []storedOwnerView
	Count     int
	CanDelete bool
}

func storedGrantAction(permission string, creator bool) string {
	action := "can redeem"
	if permission == secretpolicy.PermTokenDelete {
		action = "can delete"
	}
	if creator {
		action += " (given when stored)"
	}
	return action
}

func storedGrantTerm(g credservice.StoredGrantView) string {
	if g.ExpiresAt.IsZero() {
		return "No expiry"
	}
	term := "Expires " + displayDate(g.ExpiresAt)
	if g.Refresh {
		term += ", extends on use"
		if !g.Deadline.IsZero() && g.Deadline.After(g.ExpiresAt) {
			term += " until no later than " + displayDate(g.Deadline)
		}
	}
	return term
}

// storedOwners groups views by the agent that stored them, keeping the
// order of the first secret each agent stored.
func storedOwners(views []credservice.StoredSecretView) []storedOwnerView {
	var owners []storedOwnerView
	index := make(map[string]int)
	for _, v := range views {
		i, ok := index[v.CreatorID]
		if !ok {
			i = len(owners)
			index[v.CreatorID] = i
			owners = append(owners, storedOwnerView{Agent: v.StoredBy, Client: v.CreatorClient, CreatorID: v.CreatorID})
		}
		row := storedSecretRow{
			Ref: v.Ref, StoredBy: v.StoredBy, CreatorID: v.CreatorID, Description: v.Description,
			Stored: displayDate(v.CreatedAt), LastUsed: "Never", Size: countText(v.Size, "byte", "bytes"),
		}
		if !v.LastUsedAt.IsZero() {
			row.LastUsed = displayDate(v.LastUsedAt)
		}
		for _, g := range v.Grants {
			row.Grants = append(row.Grants, storedGrantRow{
				Agent: g.Agent, Action: storedGrantAction(g.Permission, g.Creator), Term: storedGrantTerm(g),
			})
		}
		owners[i].Secrets = append(owners[i].Secrets, row)
	}
	return owners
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
	page, ok := h.authPage(w, r, sess, "Stored Secrets")
	if !ok {
		return
	}
	page.Navigation = "secrets"
	renderPage(w, http.StatusOK, h.storedTmpl, storedViewData{
		pageData: page, Owners: storedOwners(views), Count: len(views),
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
			h.renderError(w, r, sess, http.StatusInternalServerError, "The gateway could not delete the stored secret. Try again.")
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
