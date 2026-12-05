package cloudflare

import (
	"errors"
	"fmt"
	"strings"

	"github.com/rot256/agent-oidc-gateway/internal/grants/grantval"
)

// MintFailureAuditReason identifies grant pairs dropped after minting failed.
const MintFailureAuditReason = "cloudflare_mint_failed"

const notConfigured = "cloudflare is not configured"

var (
	// ErrCloudflareMint means the gateway could not issue a granted pair.
	ErrCloudflareMint = errors.New("cloudflare token could not be created")
	// ErrGrantEnded is returned when the grant ended before a token was ready.
	ErrGrantEnded = errors.New("grant ended")
	// ErrScope means a scope is unusable or does not fit the requested target.
	ErrScope = errors.New("cloudflare scope refused")
	// ErrMint means the token could not be created or used.
	ErrMint = errors.New("cloudflare token unavailable")
)

// UnconfiguredMintError reports an attempted reservation without a manager.
func UnconfiguredMintError(pair grantval.Pair) error {
	return fmt.Errorf("%w for %s: %s", ErrCloudflareMint, pair, notConfigured)
}

// MintFailuresError reports why none of the requested pairs could be issued.
func MintFailuresError(reasons []string) error {
	return fmt.Errorf("%w (%s); request the pair again", ErrCloudflareMint, strings.Join(reasons, "; "))
}

// MintFailureReason returns the public reason shown for a dropped pair.
func MintFailureReason(err error) string {
	var cfErr *Error
	if errors.As(err, &cfErr) {
		return cfErr.Error()
	}
	return "the grant ended"
}

// Error carries a message written by the gateway, safe to show agents, and
// the underlying cause, which may hold Cloudflare's own text and only goes to
// the (scrubbed) log. Error() returns the safe message only.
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

// causeOf returns the detail to log for err.
func causeOf(err error) error {
	var e *Error
	if errors.As(err, &e) && e.cause != nil {
		return e.cause
	}
	return err
}
