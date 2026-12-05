package grants

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
	"strings"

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
	MaxTargetLength     = grantval.MaxTargetLength
	MaxPermissionLength = grantval.MaxPermissionLength

	TargetNone           = grantval.TargetNone
	TargetRepo           = grantval.TargetRepo
	TargetRepoBranch     = grantval.TargetRepoBranch
	TargetRepoPR         = grantval.TargetRepoPR
	TargetBox            = grantval.TargetBox
	TargetDestination    = grantval.TargetDestination
	TargetAWS            = grantval.TargetAWS
	TargetCloudflare     = grantval.TargetCloudflare
	TargetHetznerProject = grantval.TargetHetznerProject
	TargetHCloudDNS      = grantval.TargetHCloudDNS
)

// Forbidden OIDC/identity scopes that the gateway must never accept or forward (§5.2).
var forbiddenPermissions = map[string]struct{}{
	"openid":         {},
	"profile":        {},
	"email":          {},
	"groups":         {},
	"offline_access": {},
}

// Meta permissions set via lifetime/refresh options, not as raw (permission, target) pairs.
const (
	PermRefresh    = "gateway:refresh"
	PermLifetime3d = "gateway:lifetime:3d"
	PermLifetime7d = "gateway:lifetime:7d"
)

// ValidateScope validates a single Pocket ID permission/scope string before
// sending it to Pocket ID (§5.1, §5.2). Allows gateway permissions including
// gateway:refresh and gateway:lifetime:*; rejects OIDC identity scopes.
func ValidateScope(scope string, cat *Catalog) error {
	if scope == "" || len(scope) > MaxPermissionLength || grantval.ContainsDisallowedRune(scope) {
		return fmt.Errorf("invalid scope %q", scope)
	}
	if _, bad := forbiddenPermissions[scope]; bad {
		return fmt.Errorf("scope %q is forbidden", scope)
	}
	if githubpolicy.IsPermission(scope) {
		return nil
	}
	if aws.IsPermission(scope) {
		return nil
	}
	switch scope {
	case sshpolicy.PermSignCommit, secretpolicy.PermTokenUse, PermRefresh, PermLifetime3d, PermLifetime7d:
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
		_, err := cloudflare.ParsePermission(scope, cloudflareScopes(cat))
		return err
	}
	return fmt.Errorf("unknown permission %q", scope)
}

// ParsePair strictly validates a (permission, target) pair and returns its
// canonical form.
func ParsePair(permission, rawTarget string, cat *Catalog) (Pair, error) {
	if permission == "" || len(permission) > MaxPermissionLength || grantval.ContainsDisallowedRune(permission) {
		return Pair{}, fmt.Errorf("invalid permission %q", permission)
	}
	if len(rawTarget) > MaxTargetLength {
		return Pair{}, fmt.Errorf("target exceeds maximum length of %d bytes", MaxTargetLength)
	}
	if rawTarget != "" && grantval.ContainsDisallowedRune(rawTarget) {
		return Pair{}, fmt.Errorf("target contains disallowed control or format characters")
	}
	if _, bad := forbiddenPermissions[permission]; bad {
		return Pair{}, fmt.Errorf("permission %q is forbidden", permission)
	}
	switch permission {
	case PermRefresh, PermLifetime3d, PermLifetime7d:
		return Pair{}, fmt.Errorf("permission %q is controlled by lifetime/refresh options, not pairs", permission)
	}

	if githubpolicy.IsPermission(permission) {
		target, err := githubpolicy.ParseRepoTarget(rawTarget)
		if err != nil {
			return Pair{}, fmt.Errorf("permission %q: %w", permission, err)
		}
		return Pair{Permission: permission, Target: target}, nil
	}

	if permission == sshpolicy.PermSignCommit {
		return sshpolicy.ParseSignCommitPair(permission, rawTarget)
	}

	if aws.IsPermission(permission) {
		target, err := aws.ParseGrantTarget(rawTarget, awsTemplates(cat))
		if err != nil {
			return Pair{}, err
		}
		return Pair{Permission: permission, Target: Target{Kind: TargetAWS, AWS: target}}, nil
	}

	if secretpolicy.IsPermission(permission) {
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
		if _, err := cloudflare.ParsePermission(permission, cloudflareScopes(cat)); err != nil {
			return Pair{}, err
		}
		target, err := cloudflare.ParseTarget(rawTarget)
		if err != nil {
			return Pair{}, fmt.Errorf("permission %q: %w", permission, err)
		}
		return Pair{Permission: permission, Target: Target{Kind: TargetCloudflare, Cloudflare: target}}, nil
	}

	return Pair{}, fmt.Errorf("unknown permission %q", permission)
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

// cloudflareScopes returns the configured scopes, or nil (syntax only) for a
// nil catalog. A catalog without Cloudflare yields an empty set.
func cloudflareScopes(cat *Catalog) map[string]struct{} {
	if cat == nil {
		return nil
	}
	if cat.CloudflareScopes == nil {
		return map[string]struct{}{}
	}
	return cat.CloudflareScopes
}

// Covers reports whether held pair `held` covers requested pair `req`.
// A repo-wide target `owner/name` covers narrowed targets `owner/name@branch`
// and `owner/name#123` for the exact same permission; `ssh:<box>:<account>`
// covers its narrowed `:exec` and `:sftp` variants on the same box; an
// unlabeled project-wide Hetzner write or dangerous grant covers its labeled
// (and, for write, read) variants on the same project and a zone-wide
// hcloud:dns grant covers the records of its zone (hetznerpolicy.Covers); all
// other targets require exact equality.
func Covers(held, req Pair) bool {
	if sshpolicy.CoversMode(held, req) {
		return true
	}
	if hetznerpolicy.Covers(held, req) {
		return true
	}
	if held.Permission != req.Permission {
		return false
	}
	if held.Target == req.Target {
		return true
	}
	if githubpolicy.CoversRepo(held.Target, req.Target) {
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

// ScopesForRequest derives the sorted, deduplicated list of Pocket ID scopes
// for a set of canonical pairs plus the lifetime and refresh flags (§5.1, §5.3).
func ScopesForRequest(pairs []Pair, lifetime string, refresh bool) ([]string, error) {
	seen := make(map[string]struct{}, len(pairs)+2)
	for _, p := range pairs {
		seen[p.Permission] = struct{}{}
	}
	if refresh {
		seen[PermRefresh] = struct{}{}
	}
	switch lifetime {
	case "", "default", "12h":
		// Default 12h lease needs no gateway:lifetime:* scope.
	case "3d":
		seen[PermLifetime3d] = struct{}{}
	case "7d":
		seen[PermLifetime7d] = struct{}{}
	default:
		return nil, fmt.Errorf("unsupported lifetime %q (allowed: default, 3d, 7d)", lifetime)
	}
	scopes := make([]string, 0, len(seen))
	for s := range seen {
		scopes = append(scopes, s)
	}
	slices.Sort(scopes)
	return scopes, nil
}
