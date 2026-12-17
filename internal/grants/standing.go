package grants

import (
	"strings"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog/logpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/aws"
	"github.com/rot256/agent-oidc-gateway/internal/cloudflare"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/hcloudproxy/hetznerpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
)

// StandingClass is the decision on whether an approval-free rule makes a
// permission standing access (§5.1a), checked at use time with no request
// or grant, or only lets a request for it be approved at once.
type StandingClass int

const (
	// StandingUndecided is every permission nobody has classified. It is
	// never standing access.
	StandingUndecided StandingClass = iota
	// StandingAllowed permissions may be standing access.
	StandingAllowed
	// StandingInstantOnly permissions always need a grant; an approval-free
	// rule only approves their request at once. Reserved for Baxter
	// permissions the owner keeps out of standing access (gateway:logs)
	// and to permissions whose target only a request can supply: the
	// reference of a stored secret (token:redeem, token:delete).
	StandingInstantOnly
)

// standingClasses decides each fixed permission name. Terms only a request
// can supply are decided by config, not here: a raw secret rule with a
// redemption budget is approved at once instead. An AWS source IP is
// supplied at use time, and a dangerous Hetzner permission is scoped at use
// time by the writes the identity holds then. Reading Baxter’s log
// always needs a grant.
var standingClasses = map[string]StandingClass{
	githubpolicy.PermFull:              StandingAllowed,
	githubpolicy.PermContentsRead:      StandingAllowed,
	githubpolicy.PermContentsWrite:     StandingAllowed,
	githubpolicy.PermPullRequestsRead:  StandingAllowed,
	githubpolicy.PermPullRequestsWrite: StandingAllowed,
	githubpolicy.PermIssuesRead:        StandingAllowed,
	githubpolicy.PermIssuesWrite:       StandingAllowed,
	githubpolicy.PermActionsRead:       StandingAllowed,
	githubpolicy.PermActionsWrite:      StandingAllowed,
	githubpolicy.PermProjectsRead:      StandingAllowed,
	githubpolicy.PermProjectsWrite:     StandingAllowed,

	sshpolicy.PermSignCommit:  StandingAllowed,
	sshpolicy.PermSignTag:     StandingAllowed,
	secretpolicy.PermTokenUse: StandingAllowed,
	secretpolicy.PermTokenRaw: StandingAllowed,
	aws.Permission:            StandingAllowed,
	logpolicy.PermLogs:        StandingInstantOnly,

	secretpolicy.PermTokenRedeem: StandingInstantOnly,
	secretpolicy.PermTokenDelete: StandingInstantOnly,

	hetznerpolicy.PermHCloudRead:              StandingAllowed,
	hetznerpolicy.PermHCloudWrite:             StandingAllowed,
	hetznerpolicy.PermHCloudDNS:               StandingAllowed,
	hetznerpolicy.PermHCloudDangerous:         StandingAllowed,
	hetznerpolicy.PermHetznerStorageRead:      StandingAllowed,
	hetznerpolicy.PermHetznerStorageWrite:     StandingAllowed,
	hetznerpolicy.PermHetznerStorageDangerous: StandingAllowed,
}

// ClassifyStanding returns the decision for permission. The families whose
// names come from config are decided as a whole: ssh:<box>:<account>[:exec|:sftp]
// and cloudflare:<scope> may be standing access.
func ClassifyStanding(permission string) StandingClass {
	if class, ok := standingClasses[permission]; ok {
		return class
	}
	switch {
	case strings.HasPrefix(permission, sshpolicy.PermissionPrefix), cloudflare.IsPermission(permission):
		return StandingAllowed
	default:
		return StandingUndecided
	}
}

// StandingEligible reports whether an approval-free rule may give standing
// access to permission. It is false unless the permission is explicitly
// allowed: anything new or unlisted is approved instantly by a request and
// used through its grant.
func StandingEligible(permission string) bool {
	return ClassifyStanding(permission) == StandingAllowed
}
