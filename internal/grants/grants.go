package grants

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog/logpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/aws"
	"github.com/rot256/agent-oidc-gateway/internal/cloudflare"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/grants/grantval"
	"github.com/rot256/agent-oidc-gateway/internal/hcloudproxy/hetznerpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
)

// The value types live in the leaf package grantval so credential backends can use
// them without importing this dispatcher.
type (
	TargetKind = grantval.TargetKind
	Target     = grantval.Target
	Pair       = grantval.Pair
	Catalog    = grantval.Catalog
)

const (
	MaxTargetLength = grantval.MaxTargetLength

	TargetNone           = grantval.TargetNone
	TargetRepo           = grantval.TargetRepo
	TargetRepoBranch     = grantval.TargetRepoBranch
	TargetRepoTag        = grantval.TargetRepoTag
	TargetBox            = grantval.TargetBox
	TargetRawSecret      = grantval.TargetRawSecret
	TargetStoredSecret   = grantval.TargetStoredSecret
	TargetDestination    = grantval.TargetDestination
	TargetAWS            = grantval.TargetAWS
	TargetCloudflare     = grantval.TargetCloudflare
	TargetHetznerProject = grantval.TargetHetznerProject
	TargetHCloudDNS      = grantval.TargetHCloudDNS
	TargetProject        = grantval.TargetProject
)

// ErrUnknownPermission reports a permission name the gateway does not know.
var ErrUnknownPermission = errors.New("unknown permission")

// Forbidden OIDC/identity scopes that the gateway must never accept or forward (§5.2).
var forbiddenPermissions = map[string]struct{}{
	"openid":         {},
	"profile":        {},
	"email":          {},
	"groups":         {},
	"offline_access": {},
}

// ValidateScope validates a gateway permission name.
func ValidateScope(scope string, cat *Catalog) error {
	if scope == "" || len(scope) > grantval.MaxPermissionLength || grantval.ContainsDisallowedRune(scope) {
		return fmt.Errorf("invalid scope %q", scope)
	}
	if _, bad := forbiddenPermissions[scope]; bad {
		return fmt.Errorf("scope %q is forbidden", scope)
	}
	if githubpolicy.IsPermission(scope) || githubpolicy.IsProjectPermission(scope) {
		return nil
	}
	if aws.IsPermission(scope) {
		return nil
	}
	switch scope {
	case githubpolicy.PermToken, sshpolicy.PermSignCommit, sshpolicy.PermSignTag, secretpolicy.PermTokenUse, secretpolicy.PermTokenRaw,
		secretpolicy.PermTokenRedeem, secretpolicy.PermTokenDelete, logpolicy.PermLogs:
		return nil
	}
	if hetznerpolicy.IsPermission(scope) {
		return nil
	}
	if strings.HasPrefix(scope, sshpolicy.PermissionPrefix) {
		_, _, _, err := sshpolicy.ParsePermission(scope, cat)
		return err
	}
	if cloudflare.IsPermission(scope) {
		return cloudflare.ValidateScope(scope, cat)
	}
	return fmt.Errorf("%w %q", ErrUnknownPermission, scope)
}

// ParsePair strictly validates a (permission, target) pair and returns its
// canonical form.
func ParsePair(permission, rawTarget string, cat *Catalog) (Pair, error) {
	if permission == "" || len(permission) > grantval.MaxPermissionLength || grantval.ContainsDisallowedRune(permission) {
		return Pair{}, fmt.Errorf("invalid permission %q", permission)
	}
	if _, bad := forbiddenPermissions[permission]; bad {
		return Pair{}, fmt.Errorf("permission %q is forbidden", permission)
	}

	if githubpolicy.IsPermission(permission) || githubpolicy.IsProjectPermission(permission) {
		target, err := githubpolicy.ParsePairTarget(permission, rawTarget)
		if err != nil {
			return Pair{}, fmt.Errorf("permission %q: %w", permission, err)
		}
		return Pair{Permission: permission, Target: target}, nil
	}

	if len(rawTarget) > MaxTargetLength {
		return Pair{}, fmt.Errorf("target exceeds maximum length of %d bytes", MaxTargetLength)
	}

	if rawTarget != "" && grantval.ContainsDisallowedRune(rawTarget) {
		return Pair{}, fmt.Errorf("target contains disallowed control or format characters")
	}

	if sshpolicy.IsSignPermission(permission) {
		return sshpolicy.ParseSignPair(permission, rawTarget)
	}

	if permission == githubpolicy.PermToken {
		if rawTarget != "" {
			return Pair{}, fmt.Errorf("%s takes no target", permission)
		}
		return Pair{Permission: permission}, nil
	}

	if permission == logpolicy.PermLogs {
		return logpolicy.ParsePair(permission, rawTarget)
	}

	if aws.IsPermission(permission) {
		target, err := aws.ParseGrantTarget(rawTarget, awsTemplates(cat))
		if err != nil {
			return Pair{}, err
		}
		return Pair{Permission: permission, Target: Target{Kind: TargetAWS, AWS: target}}, nil
	}

	if permission == secretpolicy.PermTokenRaw {
		target, err := secretpolicy.ParseRawTarget(rawTarget, cat)
		if err != nil {
			return Pair{}, err
		}
		return Pair{Permission: permission, Target: target}, nil
	}

	if secretpolicy.IsStoredPermission(permission) {
		target, err := secretpolicy.ParseStoredTarget(permission, rawTarget)
		if err != nil {
			return Pair{}, err
		}
		return Pair{Permission: permission, Target: target}, nil
	}

	if permission == secretpolicy.PermTokenUse {
		target, err := secretpolicy.ParseDestinationTarget(rawTarget, cat)
		if err != nil {
			return Pair{}, fmt.Errorf("permission %q: %w", permission, err)
		}
		return Pair{Permission: permission, Target: target}, nil
	}

	if hetznerpolicy.IsPermission(permission) {
		return hetznerpolicy.ParsePair(permission, rawTarget, cat)
	}

	if strings.HasPrefix(permission, sshpolicy.PermissionPrefix) {
		return sshpolicy.ParsePair(permission, rawTarget, cat)
	}

	if cloudflare.IsPermission(permission) {
		return cloudflare.ParsePair(permission, rawTarget, cat)
	}

	return Pair{}, fmt.Errorf("%w %q", ErrUnknownPermission, permission)
}

// awsTemplates returns the configured AWS templates, or nil (syntax only)
// for a nil catalog. A catalog without AWS templates yields an empty set.
func awsTemplates(cat *Catalog) map[string]struct{} {
	if cat == nil {
		return nil
	}
	if cat.AWSTemplates == nil {
		return map[string]struct{}{}
	}
	return cat.AWSTemplates
}

// Covers reports whether held grants the requested pair, including any
// broader matches allowed by the corresponding policy.
func Covers(held, req Pair) bool {
	if sshpolicy.CoversMode(held, req) {
		return true
	}
	if hetznerpolicy.Covers(held, req) {
		return true
	}
	if githubpolicy.Covers(held, req) {
		return true
	}
	if held.Permission != req.Permission {
		return false
	}
	if held.Target == req.Target {
		return true
	}
	return false
}

// CanonicalizePairs deduplicates and sorts pairs deterministically.
func CanonicalizePairs(pairs []Pair) ([]Pair, error) {
	if len(pairs) == 0 {
		return nil, errors.New("at least one (permission, target) pair is required")
	}
	sorted := append([]Pair(nil), pairs...)
	slices.SortFunc(sorted, func(a, b Pair) int {
		if c := cmp.Compare(a.Permission, b.Permission); c != 0 {
			return c
		}
		return cmp.Compare(a.Target.String(), b.Target.String())
	})
	out := make([]Pair, 0, len(sorted))
	for _, p := range sorted {
		if len(out) == 0 || out[len(out)-1] != p {
			out = append(out, p)
		}
	}
	return out, nil
}

// SubtractHeld returns the pairs from requested that are not already covered by held.
func SubtractHeld(requested, held []Pair) []Pair {
	var missing []Pair
	for _, req := range requested {
		covered := false
		for _, h := range held {
			if Covers(h, req) {
				covered = true
				break
			}
		}
		if !covered {
			missing = append(missing, req)
		}
	}
	return missing
}
