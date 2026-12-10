package cloudflare

import (
	"errors"
	"fmt"
)

const notConfigured = "cloudflare is not configured"

var (
	// ErrGrantEnded is returned when the grant ended before a token was ready.
	ErrGrantEnded = errors.New("grant ended")
	// ErrScope means a scope is unusable or does not fit the requested target.
	ErrScope = errors.New("cloudflare scope refused")
	// ErrMint means the token could not be created or used.
	ErrMint = errors.New("cloudflare token unavailable")
)

// Error carries a message written by the gateway, safe to show agents, and
// the underlying cause, which only goes to the audit log via errSummary.
// Error() returns the safe message only.
type Error struct {
	kind   error
	public string
	cause  error
}

func (e *Error) Error() string { return e.public }

// Unwrap exposes the kind (ErrScope, ErrMint), never the cause.
func (e *Error) Unwrap() error { return e.kind }

func scopeError(format string, args ...any) *Error {
	return &Error{kind: ErrScope, public: fmt.Sprintf(format, args...)}
}

func mintError(public string, cause error) *Error {
	return &Error{kind: ErrMint, public: public, cause: cause}
}

// apiFailure turns a Cloudflare API failure into a fixed message that names
// only the operation, the HTTP status and Cloudflare's numeric codes.
func apiFailure(op string, err error) *Error {
	var apiErr *APIError
	if errors.As(err, &apiErr) {
		return mintError(fmt.Sprintf("Cloudflare API refused to %s (%s)", op, apiErr.summary()), err)
	}
	return mintError(fmt.Sprintf("Cloudflare API unreachable while trying to %s", op), err)
}

// auditError logs only the structured summary, never an upstream message or
// request data such as the Authorization header.
func auditError(err error) string {
	var e *Error
	if errors.As(err, &e) && e.cause != nil {
		err = e.cause
	}
	return errSummary(err)
}
