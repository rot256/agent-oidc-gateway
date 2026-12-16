package credservice

import (
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/errcode"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
)

// GuardDelivery can interrupt this response without taking down unrelated
// requests on the same connection.
type signatureDelivery struct{ *http.ResponseController }

func (d *signatureDelivery) Close() error {
	return d.SetWriteDeadline(time.Now())
}

func (c *memoryCore) serveSign(w http.ResponseWriter, r *http.Request, identity Identity, tag bool) int {
	payload, err := io.ReadAll(io.LimitReader(r.Body, sshpolicy.MaxSignPayloadBytes+1))
	if err != nil {
		return writeControlError(w, http.StatusBadRequest, errcode.InvalidInput, "Could not read the Git object.", nil)
	}
	if len(payload) > sshpolicy.MaxSignPayloadBytes {
		return writeControlError(w, http.StatusRequestEntityTooLarge, errcode.BodyTooLarge, "Signing payload exceeds 1 MiB.", nil)
	}
	s, err := identity.openStream(r.Context())
	if err != nil {
		return writeOperationError(w, err)
	}
	defer s.Close()
	sign := c.SignCommit
	if tag {
		sign = c.SignTag
	}
	res, err := sign(s.Context, s.SessionID, payload)
	if err != nil {
		return signHTTPError(w, err)
	}
	delivery := &signatureDelivery{http.NewResponseController(w)}
	release, err := res.GuardDelivery(s.Context, delivery)
	if err != nil {
		return signHTTPError(w, err)
	}
	defer release()
	w.Header().Set("Content-Type", "application/octet-stream")
	if _, err := io.WriteString(w, res.Signature); err != nil || delivery.Flush() != nil {
		return http.StatusBadGateway
	}
	return http.StatusOK
}

func signHTTPError(w http.ResponseWriter, err error) int {
	var missing *MissingGrantError
	switch {
	case errors.Is(err, sshpolicy.ErrSigningNotConfigured):
		return writeControlError(w, http.StatusNotFound, errcode.SigningNotConfigured, "Signing is not configured.", nil)
	case errors.As(err, &missing), errors.Is(err, ErrAccessDenied):
		return writeControlError(w, http.StatusForbidden, errcode.GrantMissing, "No matching signing grant.", nil)
	case errors.Is(err, sshpolicy.ErrCommitIdentityMismatch), errors.Is(err, sshpolicy.ErrTagIdentityMismatch):
		return writeControlError(w, http.StatusForbidden, errcode.SigningIdentityMismatch, "Git identity does not match the configured signer.", nil)
	case errors.Is(err, sshpolicy.ErrInvalidCommit), errors.Is(err, sshpolicy.ErrInvalidTag), errors.Is(err, sshpolicy.ErrPayloadTooLarge):
		return writeControlError(w, http.StatusBadRequest, errcode.InvalidInput, "Expected an unsigned Git object of the requested type.", nil)
	default:
		return writeOperationError(w, err)
	}
}
