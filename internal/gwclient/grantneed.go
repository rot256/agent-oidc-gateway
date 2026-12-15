package gwclient

import (
	"math"
	"net/http"
	"regexp"
	"strings"

	"github.com/rot256/agent-oidc-gateway/internal/aws"
	"github.com/rot256/agent-oidc-gateway/internal/errcode"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/grants/grantval"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
)

var reCapabilityHintName = regexp.MustCompile(`^[a-z0-9]+(?:-[a-z0-9]+)*$`)

// maxGrantNeeds bounds the missing pairs gw prints from one Bxtion error.
const maxGrantNeeds = 16

// sanitizeGrantNeeds keeps the missing pairs that are valid grant selectors,
// so a hint never prints anything Bxtion would not accept as a pair. An
// alternative that is not a valid selector is dropped.
func sanitizeGrantNeeds(in []GrantNeed) []GrantNeed {
	var out []GrantNeed
	for _, n := range in {
		if len(out) >= maxGrantNeeds {
			break
		}
		if !isValidGrantNeed(n) {
			continue
		}
		if alt := n.Alternative; alt != nil {
			n.Alternative = nil
			if n.Refused && alt.Alternative == nil && !alt.Refused && isValidGrantNeed(*alt) {
				a := *alt
				n.Alternative = &a
			}
		}
		out = append(out, n)
	}
	return out
}

func isValidGrantNeed(n GrantNeed) bool {
	if n.Capability {
		if len(n.Permission) > 64 || !reCapabilityHintName.MatchString(n.Permission) {
			return false
		}
		if n.Target != "" {
			if _, err := githubpolicy.ParseRepoTarget(n.Target); err != nil {
				return false
			}
		}
		if n.MaxRedemptions < 0 || n.MaxRedemptions > math.MaxInt32 {
			return false
		}
		if n.SourceIP != "" {
			addr, err := aws.ParseAgentSourceIP(n.SourceIP)
			if err != nil || addr.String() != n.SourceIP {
				return false
			}
		}
		return true
	}
	if _, err := grants.ParsePair(n.Permission, n.Target, nil); err != nil {
		return false
	}
	if n.MaxRedemptions != 0 && (n.Permission != secretpolicy.PermTokenRaw || n.MaxRedemptions < 0 || n.MaxRedemptions > math.MaxInt32) {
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

func (n GrantNeed) hintPair() grantval.HintPair {
	return grantval.HintPair{Permission: n.Permission, Target: n.Target, SourceIP: n.SourceIP, MaxRedemptions: n.MaxRedemptions}
}

// standingUseText says that a pair is standing access, usable at once.
const standingUseText = "standing access: no bx add needed"

// formatGrantHintNeeds says what to do about sanitized needs: one `gw add`
// command for the pairs policy allows, and for each pair policy refuses,
// to ask the human and the allowed alternative if there is one. A pair
// standing access covers is named as such, never with gw add. It is
// terminal-safe and must not be sanitized again.
func formatGrantHintNeeds(needs []GrantNeed) string {
	var add []grantval.HintPair
	var intentAdd []grantval.HintPair
	var parts []string
	for _, n := range needs {
		switch {
		case n.Standing && !n.Refused:
			label := n.Permission
			if n.Target != "" {
				label += "=" + n.Target
			}
			parts = append(parts, EscapeDisplayName(label)+" ("+standingUseText+")")
			continue
		case !n.Refused && n.RequiresIntent:
			intentAdd = append(intentAdd, n.hintPair())
			continue
		case !n.Refused:
			add = append(add, n.hintPair())
			continue
		}
		msg := "Bxtion policy does not allow " + EscapeDisplayName(n.Permission+"="+n.Target) + ": ask the human"
		if alt := n.Alternative; alt != nil {
			use := standingUseText
			if !alt.Standing {
				use = grantval.FormatRequestHint([]grantval.HintPair{alt.hintPair()})
			}
			msg += ", or use " + EscapeDisplayName(alt.Permission+"="+alt.Target) + " instead (" + use + ")"
		}
		parts = append(parts, msg)
	}
	if len(intentAdd) > 0 {
		parts = append([]string{"submit an intent with bx intent \"...\" first, then " + grantval.FormatRequestHint(intentAdd)}, parts...)
	}
	if len(add) > 0 {
		parts = append([]string{grantval.FormatRequestHint(add)}, parts...)
	}
	return strings.Join(parts, "; ")
}

// isMissingGrant reports whether e is a Bxtion 403 grant_missing denial.
func (e *RemoteAPIError) isMissingGrant() bool {
	return e != nil && e.Status == http.StatusForbidden && e.Code == errcode.GrantMissing.String()
}

// grantHint returns the `gw add` command for the pairs a grant_missing
// denial names, or "" when Bxtion named none.
func (e *RemoteAPIError) grantHint() string {
	if !e.isMissingGrant() {
		return ""
	}
	return formatGrantHintNeeds(sanitizeGrantNeeds(e.Need))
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
