package secretpolicy

import (
	"strings"

	"github.com/rot256/agent-oidc-gateway/internal/grants/grantval"
)

// DestinationRule holds the parsed patterns of a `token:use [target]`
// credential group rule. config.CredentialRule embeds it.
type DestinationRule struct {
	SecretPattern string // secret name pattern (token:use)
	OriginPattern string // canonical https:// origin pattern (token:use)
	HasOrigin     bool
}

// ParseRule parses the target of a `token:use [target]` credential group rule
// into its canonical rule target and patterns: an origin pattern, a
// secret@origin pattern or a secret pattern. It never fails.
func ParseRule(target string) (string, DestinationRule) {
	if target == "" || target == "*" {
		return target, DestinationRule{}
	}
	if strings.HasPrefix(strings.ToLower(target), "https://") {
		originPat := strings.ToLower(target)
		if !strings.Contains(originPat, "*") {
			if canon, err := CanonicalHTTPSOrigin(target); err == nil {
				originPat = canon
			}
		}
		return originPat, DestinationRule{
			OriginPattern: originPat,
			HasOrigin:     true,
		}
	}
	if atIdx := strings.IndexByte(target, '@'); atIdx >= 0 {
		secretPat := target[:atIdx]
		originPat := target[atIdx+1:]
		if !strings.Contains(originPat, "*") {
			if canon, err := CanonicalHTTPSOrigin(originPat); err == nil {
				originPat = canon
			}
		} else {
			originPat = strings.ToLower(originPat)
		}
		return secretPat + "@" + originPat, DestinationRule{
			SecretPattern: secretPat,
			OriginPattern: originPat,
			HasOrigin:     true,
		}
	}
	return target, DestinationRule{
		SecretPattern: target,
	}
}

// MatchesDestination reports whether pair falls inside the token:use rule
// with the canonical rule target ruleTarget and patterns r.
func (r DestinationRule) MatchesDestination(ruleTarget string, pair grantval.Pair) bool {
	if pair.Permission != PermTokenUse {
		return false
	}
	if pair.Target.Kind != grantval.TargetDestination {
		return false
	}
	if pair.Target.Secret == "" && pair.Target.Destination == "" {
		return false
	}
	if ruleTarget == "" || ruleTarget == "*" {
		return true
	}
	if r.SecretPattern != "" {
		if pair.Target.Secret == "" || !grantval.MatchGlob(r.SecretPattern, pair.Target.Secret) {
			return false
		}
	}
	if r.HasOrigin {
		if pair.Target.Destination == "" || !grantval.MatchGlob(r.OriginPattern, pair.Target.Destination) {
			return false
		}
	}
	return true
}
