package gwclient

import (
	"errors"
	"net/http"

	"github.com/rot256/agent-oidc-gateway/internal/aws"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/grants/grantval"
)

// maxGrantNeeds bounds the missing pairs gw prints from one gateway error.
const maxGrantNeeds = 16

// sanitizeGrantNeeds keeps the missing pairs that are valid grant selectors,
// so a hint never prints anything the gateway would not accept as a pair.
func sanitizeGrantNeeds(in []GrantNeed) []GrantNeed {
	var out []GrantNeed
	for _, n := range in {
		if len(out) >= maxGrantNeeds {
			break
		}
		if isValidGrantNeed(n) {
			out = append(out, n)
		}
	}
	return out
}

func isValidGrantNeed(n GrantNeed) bool {
	if _, err := grants.ParsePair(n.Permission, n.Target, nil); err != nil {
		return false
	}
	if n.SourceIP == "" {
		return true
	}
	if !aws.IsPermission(n.Permission) {
		return false
	}
	addr, err := aws.ParseAgentSourceIP(n.SourceIP)
	return err == nil && addr.String() == n.SourceIP
}

func formatGrantHintNeeds(needs []GrantNeed) string {
	if len(needs) == 0 {
		return ""
	}
	pairs := make([]grantval.HintPair, len(needs))
	for i, n := range needs {
		pairs[i] = grantval.HintPair{Permission: n.Permission, Target: n.Target, SourceIP: n.SourceIP}
	}
	return grantval.FormatRequestHint(pairs)
}

// isMissingGrant reports whether e is a gateway 403 grant_missing denial.
func (e *RemoteAPIError) isMissingGrant() bool {
	return e != nil && e.Status == http.StatusForbidden && e.Code == "grant_missing"
}

// grantHint returns the `gw add` command for the pairs a grant_missing
// denial names, or "" when the gateway named none.
func (e *RemoteAPIError) grantHint() string {
	if !e.isMissingGrant() {
		return ""
	}
	return formatGrantHintNeeds(sanitizeGrantNeeds(e.Need))
}

// IsMissingGrantError reports whether err is a gateway 403 grant_missing denial.
func IsMissingGrantError(err error) bool {
	var apiErr *RemoteAPIError
	return errors.As(err, &apiErr) && apiErr.isMissingGrant()
}

// FormatGrantHint formats a safe `gw add` hint when err is a gateway 403
// grant_missing error naming the missing pairs. Printable targets use POSIX
// single-quote quoting (escaping embedded single quotes) so the command is
// byte-exact in every POSIX shell regardless of locale. Targets containing
// control, Unicode format, or U+2028/U+2029 line/paragraph separator runes do
// not emit a shell command; instead they render visible escapes, warn about
// invisible characters, and provide the exact JSON payload for
// `gw add --json -`.
func FormatGrantHint(err error) string {
	var apiErr *RemoteAPIError
	if !errors.As(err, &apiErr) {
		return ""
	}
	return apiErr.grantHint()
}

// withGrantHint appends the `gw add` hint of a grant_missing denial to its
// sanitized diagnostic. The hint is terminal-safe by construction and must
// not be sanitized again, which would double its escapes.
func withGrantHint(msg string, e *RemoteAPIError) string {
	if hint := e.grantHint(); hint != "" {
		return msg + "; " + hint
	}
	return msg
}

// MissingGrantError is a missing grant gw names together with the `gw add`
// command that requests it. It unwraps to the provider's sentinel (for
// example ErrAWSGrant) so callers keep classifying it with errors.Is.
type MissingGrantError struct {
	Needs  []GrantNeed
	reason error
	detail string
}

// newMissingGrantError returns a MissingGrantError for reason naming needs.
// detail is appended to the reason's text and is sanitized here.
func newMissingGrantError(reason error, detail string, needs []GrantNeed) *MissingGrantError {
	return &MissingGrantError{Needs: sanitizeGrantNeeds(needs), reason: reason, detail: SanitizeDisplayText(detail)}
}

func (e *MissingGrantError) Error() string {
	msg := e.reason.Error() + e.detail
	if hint := formatGrantHintNeeds(e.Needs); hint != "" {
		msg += "; " + hint
	}
	return msg
}

func (e *MissingGrantError) Unwrap() error            { return e.reason }
func (e *MissingGrantError) hasRemediationHint() bool { return len(e.Needs) > 0 }
