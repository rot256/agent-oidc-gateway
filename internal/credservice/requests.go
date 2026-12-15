package credservice

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"math"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog/logpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/aws"
	"github.com/rot256/agent-oidc-gateway/internal/cloudflare"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/enroll"
	"github.com/rot256/agent-oidc-gateway/internal/errcode"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/grants/grantval"
	"github.com/rot256/agent-oidc-gateway/internal/gwcompat"
	"github.com/rot256/agent-oidc-gateway/internal/hcloudproxy/hetznerpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/requestid"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/termtext"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
)

const (
	maxLiveGrantsPerIdentity  = 512
	maxSubmissionsPerIdentity = 4
	maxRequestIDAttempts      = 64
)

var (
	errLiveGrantLimit            = errors.New("identity live grant limit reached")
	errSubmissionLimit           = errors.New("identity submission limit reached")
	errInvalidDefaultLifetime    = errors.New("invalid defaults.lifetime")
	errInvalidDefaultRedemptions = errors.New("invalid defaults.max_redemptions")
	errInvalidDefaultIP          = errors.New("invalid defaults.source_ip")
	errEmptyRequest              = errors.New("at least one pair is required")
	errOperationFenced           = errors.New("access changed during the request")
	errRequestIDCollision        = errors.New("request ID collision retry limit exceeded")
)

// ErrActiveIdentityLimit reports that the client already has max_sessions
// active identities, so another identity cannot start using access.
var ErrActiveIdentityLimit = errors.New("client active identity limit reached")

var awsPermission = grantval.PermissionCapability{
	Permission:   "aws:assume",
	TargetFormat: "TEMPLATE[@EXACT-RESOURCE-ARN]",
	TargetKind:   grantval.CapabilityTargetKindRequired,
	TargetSyntax: "<template>",
	TargetNote:   "TEMPLATE[@EXACT-RESOURCE-ARN]",
	Description:  "Assume a configured AWS role.",
}

// PairIssue identifies a rejected input by its zero-based position. It does not
// echo unvalidated input, which can include a credential pasted in error.
type PairIssue struct {
	Index      int          `json:"index"`
	Code       errcode.Code `json:"code"`
	Message    string       `json:"message"`
	Usage      string       `json:"usage,omitempty"`
	Suggestion string       `json:"suggestion,omitempty"`
	// Alternative is an allowed pair to request instead of a pair policy
	// refuses, when one exists.
	Alternative *GrantNeed `json:"alternative,omitempty"`
	// Capability names the capability the input at Index requested and
	// Pair the expanded pair the issue is about. Both come from config and
	// the validated target, never echoing unvalidated input.
	Capability string `json:"capability,omitempty"`
	Pair       string `json:"pair,omitempty"`
}

type batchError struct {
	issues []PairIssue
	// retryAfter is the longest wait an upstream rate limit asked for,
	// for the pairs refused with errcode.RateLimited.
	retryAfter time.Duration
}

func (e *batchError) Error() string { return "The batch was rejected. See the listed pairs." }

// RequestPairResult describes the terms of a requested or live pair.
type RequestPairResult struct {
	Permission           string   `json:"permission"`
	Target               string   `json:"target"`
	RepoFullName         string   `json:"repo_full_name,omitempty"`
	RepoID               int64    `json:"repo_id,omitzero"`
	SourceIP             string   `json:"source_ip,omitempty"`
	SourceIPs            []string `json:"source_ips,omitempty"`
	RawDeliverable       bool     `json:"raw_deliverable,omitempty"`
	MaxRedemptions       int      `json:"max_redemptions,omitzero"`
	RemainingRedemptions *int     `json:"remaining_redemptions,omitzero"`
	Lifetime             string   `json:"lifetime"`
	AccessDuration       string   `json:"access_duration,omitempty"`
	MaxLifetime          string   `json:"max_lifetime,omitempty"`
	Refresh              bool     `json:"refresh"`
	// Capability names the capability the pair was requested through.
	Capability  *CapabilityRefView `json:"capability,omitzero"`
	Scope       *[]string          `json:"scope,omitzero"`
	Disposition Disposition        `json:"disposition,omitempty"`
	Outcome     PairOutcome        `json:"outcome,omitempty"`
	GrantID     string             `json:"grant_id,omitempty"`
	ExpiresAt   *time.Time         `json:"expires_at,omitzero"`
	// Deadline is when a live grant ends at the latest, however it
	// refreshes: approval plus its maximum lifetime.
	Deadline *time.Time `json:"deadline,omitzero"`
}

func derivedPairTerms(cfg *config.Config, pair grants.Pair) (awsSourceIPs []string, rawDeliverable bool) {
	if aws.IsPermission(pair.Permission) {
		awsSourceIPs = cfg.AWS.Templates[pair.Target.AWS.Template].CanonicalSourceIPs()
	}
	switch pair.Permission {
	case secretpolicy.PermTokenRaw:
		rawDeliverable = true
	case secretpolicy.PermTokenUse:
		rawDeliverable = cfg.Secrets[pair.Target.Secret].Raw
	}
	return awsSourceIPs, rawDeliverable
}

func deadlinePointer(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

func pairResult(ps pairWithSpec) RequestPairResult {
	res := RequestPairResult{
		Permission: ps.pair.Permission, Target: ps.pair.Target.String(),
		SourceIP: ps.awsSourceIP, SourceIPs: slices.Clone(ps.awsSourceIPs),
		RawDeliverable: ps.rawDeliverable, MaxRedemptions: ps.maxRedemptions,
		Lifetime: ps.spec.lifetimeLabel, Refresh: ps.spec.refresh,
		Capability: capabilityRefView(ps.capability),
	}
	if ps.spec.accessDur != 0 {
		res.AccessDuration = grantval.FormatLifetime(ps.spec.accessDur)
	}
	if ps.spec.maxDur != 0 {
		res.MaxLifetime = grantval.FormatLifetime(ps.spec.maxDur)
	}
	if ps.scope != nil {
		scope := make([]string, 0, len(ps.scope))
		for _, pair := range ps.scope {
			scope = append(scope, pair.Target.String())
		}
		res.Scope = &scope
	}
	return res
}

func (c *memoryCore) effectiveGrantSpecLocked(g *grantState, pair grants.Pair) pairWithSpec {
	awsSourceIPs, rawDeliverable := derivedPairTerms(c.cfg, pair)
	return pairWithSpec{
		pair:               pair,
		spec:               pairGrantSpec{lifetimeLabel: g.lifetime, accessDur: g.accessDuration, refresh: g.refreshable, maxDur: g.maxLifetime},
		scope:              slices.Clone(g.hetznerScope),
		branchPrefix:       g.branchPrefix,
		agentName:          g.agentName,
		client:             g.client,
		capability:         g.capability,
		awsSourceIP:        g.awsSourceIP(),
		awsSourceIPs:       awsSourceIPs,
		cloudflareResource: g.cloudflareResource,
		maxRedemptions:     g.maxRedemptions,
		rawDeliverable:     rawDeliverable,
	}
}

func (c *memoryCore) liveGrantResultLocked(s *sessionState, g *grantState, pair grants.Pair) RequestPairResult {
	res := pairResult(c.effectiveGrantSpecLocked(g, pair))
	b := g.repoBindings[repoSlug(pair)]
	res.RepoFullName, res.RepoID = b.slug, b.id
	res.GrantID = g.id
	res.RemainingRedemptions = g.remainingRawBudget()
	res.ExpiresAt = deadlinePointer(earliestDeadline(g.expiry(), s.deadline))
	res.Deadline = deadlinePointer(g.hardDeadline())
	return res
}

// Only in-flight preparations need a fence entry. Withdrawal invalidates it
// without keeping a tombstone for idle identities.
type requestFence struct {
	peer   enroll.Peer
	ctx    context.Context
	cancel context.CancelFunc
	users  int
}

func (c *memoryCore) fenceRequestsLocked(id string) {
	if fence := c.operations[id]; fence != nil {
		delete(c.operations, id)
		fence.cancel()
	}
}

func (c *memoryCore) captureRequestFenceLocked(id string, peer enroll.Peer, countSubmission bool) (*requestFence, error) {
	if countSubmission {
		if c.submissions[id] >= maxSubmissionsPerIdentity {
			return nil, errSubmissionLimit
		}
		c.submissions[id]++
	}
	fence := c.operations[id]
	if fence == nil {
		ctx, cancel := context.WithCancel(c.baseCtx)
		fence = &requestFence{peer: peer, ctx: ctx, cancel: cancel}
		c.operations[id] = fence
	}
	fence.users++
	return fence, nil
}

func (c *memoryCore) dropRequestFence(id string, fence *requestFence, countSubmission bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if countSubmission {
		c.submissions[id]--
		if c.submissions[id] == 0 {
			delete(c.submissions, id)
		}
	}
	fence.users--
	if fence.users == 0 && c.operations[id] == fence {
		c.fenceRequestsLocked(id)
	}
}

type requestPair struct {
	pairWithSpec
	index int
	// from is set on a pair expanded from a capability.
	from *capabilityOrigin
	slug string
	// standing marks a pair that an approval-free rule covers at use time
	// and that names no request-time terms: gw add records it, but no
	// grant or approval is involved (§5.1a).
	standing bool
}

func pairUsage(permission string) string {
	switch {
	case permission == githubpolicy.PermContentsWrite:
		return permission + "=OWNER/REPO@<branch-pattern>[ delete] or " + permission + "=OWNER/REPO@tag:<tag-pattern>[ delete][ update]"
	case githubpolicy.IsPermission(permission):
		return permission + "=OWNER/REPO"
	case githubpolicy.IsProjectPermission(permission):
		return permission + "=OWNER/NUMBER"
	case aws.IsPermission(permission):
		return "aws:assume=TEMPLATE[@EXACT-RESOURCE-ARN]"
	case permission == sshpolicy.PermSignCommit:
		return "sign:commit (no target)"
	case permission == sshpolicy.PermSignTag:
		return "sign:tag (no target)"
	case permission == githubpolicy.PermToken:
		return "github:token (no target)"
	case permission == logpolicy.PermLogs:
		return "gateway:logs (no target)"
	case strings.HasPrefix(permission, "ssh:"):
		return "ssh:BOX:ACCOUNT[:exec][=BOX]"
	case permission == secretpolicy.PermTokenRaw:
		return "token:raw=SECRET"
	case permission == secretpolicy.PermTokenUse:
		return "token:use=https://HOST[:PORT] or token:use=NAME@https://HOST[:PORT]"
	case secretpolicy.IsStoredPermission(permission):
		return permission + "=bxref:stored/<id>"
	case cloudflare.IsPermission(permission):
		return "cloudflare:SCOPE=ZONE or cloudflare:SCOPE=account"
	case hetznerpolicy.IsPermission(permission):
		if usage := hetznerpolicy.Usage(permission); usage != "" {
			return usage
		}
	}
	return "permission=target from GET /gw/v1/capabilities"
}

// add records an issue for the pair at index, once per code. It returns the
// recorded issue, or nil when that pair already has an issue with this code.
func (e *batchError) add(index int, permission string, code errcode.Code, message, suggestion string) *PairIssue {
	return e.addFor(index, permission, nil, code, message, suggestion)
}

// addFor records an issue like add, for an expanded pair of a capability
// when from is set: each expanded pair gets its own issue naming the
// capability and the pair.
func (e *batchError) addFor(index int, permission string, from *capabilityOrigin, code errcode.Code, message, suggestion string) *PairIssue {
	issue := PairIssue{Index: index, Code: code, Message: message, Usage: pairUsage(permission), Suggestion: suggestion}
	if from != nil {
		issue.Capability, issue.Pair = from.ref.Name, from.pair
	}
	for _, existing := range e.issues {
		if existing.Index == index && existing.Code == code && existing.Pair == issue.Pair {
			return nil
		}
	}
	e.issues = append(e.issues, issue)
	return &e.issues[len(e.issues)-1]
}

// capabilityMeta is shared across all pairs expanded from one capability
// input: its reference, description, expanded membership, and which
// provider-specific terms at least one member consumes.
type capabilityMeta struct {
	ref              config.CapabilityRef
	description      string
	pairs            []grants.Pair
	defID            string
	hasAWS           bool
	hasAgentSourceIP bool
	hasRaw           bool
}

// capabilityOrigin is the capability an expanded pair came from and the
// pair as expanded ("<permission>[=<target>]").
type capabilityOrigin struct {
	ref  config.CapabilityRef
	pair string
	meta *capabilityMeta
}

func (o *capabilityOrigin) capabilityRef() config.CapabilityRef {
	if o == nil {
		return config.CapabilityRef{}
	}
	return o.ref
}

func (o *capabilityOrigin) capabilityDescription() string {
	if o == nil || o.meta == nil {
		return ""
	}
	return o.meta.description
}

func (o *capabilityOrigin) capabilityPairs() []grants.Pair {
	if o == nil || o.meta == nil {
		return nil
	}
	return slices.Clone(o.meta.pairs)
}

func (o *capabilityOrigin) capabilityDefID() string {
	if o == nil || o.meta == nil {
		return ""
	}
	return o.meta.defID
}

// expandedInput is one pair of a request: as given, or expanded from the
// capability the input at index names.
type expandedInput struct {
	index int
	input PairInput
	from  *capabilityOrigin
}

// expandCapabilities replaces each input naming a capability that applies
// to client by the capability's pairs, with the input's terms. A name no
// capability for client has stays as given: it is refused as an unknown
// permission, as for a name no capability has. It returns the pairs and
// how many there are.
func expandCapabilities(inputs []PairInput, cfg *config.Config, catalog *grants.Catalog, client, agentName string, signingConfigured bool, bad *batchError) ([]expandedInput, int) {
	expanded := make([]expandedInput, 0, len(inputs))
	for i, input := range inputs {
		capability, ok := cfg.CapabilityForRequest(input.Permission, client, agentName, input.Target, signingConfigured)
		if !ok {
			expanded = append(expanded, expandedInput{index: i, input: input})
			continue
		}
		target, err := capability.ParseTarget(input.Target)
		if err != nil {
			usage := capability.Name
			if capability.UsesRepo {
				usage += "=OWNER/REPO"
			}
			bad.issues = append(bad.issues, PairIssue{
				Index: i, Code: errcode.InvalidPair, Capability: capability.Name, Usage: usage,
				Message:    "The target does not match the capability.",
				Suggestion: "Use the target format shown by bx caps.",
			})
			continue
		}
		ref := config.CapabilityRef{Name: capability.Name, Target: target}
		meta := &capabilityMeta{
			ref:         ref,
			description: capability.Description,
		}
		// The target as given expands: its spelling is checked against
		// GitHub like any repository named directly. Actual collisions
		// between distinct templates (e.g. "{repo}" and "acme/app" when
		// requesting "acme/app") are deduplicated here.
		type member struct {
			cp PairInput
			p  config.CapabilityPair
		}
		var members []member
		for _, p := range capability.Expand(input.Target, agentName) {
			if pair, err := grants.ParsePair(p.Permission, p.Target, catalog); err == nil {
				if slices.Contains(meta.pairs, pair) {
					continue
				}
				meta.pairs = append(meta.pairs, pair)
				if pair.Permission == secretpolicy.PermTokenRaw {
					meta.hasRaw = true
				}
				if aws.IsPermission(pair.Permission) {
					meta.hasAWS = true
					if tmpl, ok := cfg.AWS.Templates[pair.Target.AWS.Template]; ok && tmpl.EffectiveSourceIPFromAgent() {
						meta.hasAgentSourceIP = true
					}
				}
			}
			cp := input
			cp.Permission, cp.Target = p.Permission, p.Target
			members = append(members, member{cp: cp, p: p})
		}
		meta.defID = capabilityDefinitionID(meta.description, meta.pairs)
		for _, m := range members {
			expanded = append(expanded, expandedInput{
				index: i,
				input: m.cp,
				from:  &capabilityOrigin{ref: ref, pair: m.p.String(), meta: meta},
			})
		}
	}
	return expanded, len(expanded)
}

func validatePairs(req RequestAccessInput, cfg *config.Config, catalog *grants.Catalog, signingConfigured bool) ([]requestPair, *batchError) {
	bad := &batchError{}
	specs := make([]requestPair, 0, len(req.Pairs))
	seen := make(map[grants.Pair]requestPair)
	repos := make(map[string]requestPair)
	agentName := req.Identity.principal().Name()
	branchPrefix := req.Identity.principal().BranchPrefix()

	client := req.Identity.Client()
	effectiveSigning := !req.public || signingConfigured
	expanded, total := expandCapabilities(req.Pairs, cfg, catalog, client, agentName, effectiveSigning, bad)
	if total > maxPairsPerRequest {
		bad.add(0, "", errcode.InvalidPair, "The request expands to more than 128 pairs.", "Request fewer capabilities or pairs at once.")
		return nil, bad
	}

	for _, entry := range expanded {
		i, input, from := entry.index, entry.input, entry.from
		add := func(permission string, code errcode.Code, message, suggestion string) *PairIssue {
			return bad.addFor(i, permission, from, code, message, suggestion)
		}
		pair, err := grants.ParsePair(input.Permission, input.Target, catalog)
		if err != nil {
			if errors.Is(err, grants.ErrUnknownPermission) {
				add(input.Permission, errcode.InvalidPair, "This is not a permission or capability Bxtion knows.", "Run \"bx caps\" to see the capabilities and \"bx caps --full\" to see every permission you can request.")
			} else {
				add(input.Permission, errcode.InvalidPair, "The permission or target does not match the catalog.", "Use the permission and target format shown in capabilities.")
			}
			continue
		}
		item := requestPair{
			pairWithSpec: pairWithSpec{
				pair:                  pair,
				branchPrefix:          branchPrefix,
				agentName:             agentName,
				client:                client,
				capability:            from.capabilityRef(),
				capabilityDescription: from.capabilityDescription(),
				capabilityPairs:       from.capabilityPairs(),
				capabilityDefID:       from.capabilityDefID(),
			},
			index: i,
			from:  from,
		}
		budget := input.MaxRedemptions
		if budget == nil {
			budget = req.MaxRedemptions
		}
		if pair.Permission == secretpolicy.PermTokenRaw {
			if budget != nil {
				if *budget <= 0 || *budget > math.MaxInt32 {
					add(pair.Permission, errcode.InvalidMaxRedemptions, "The redemption limit must be a positive integer up to 2147483647.", "Omit max_redemptions to request unlimited redemptions.")
					continue
				}
				item.maxRedemptions = *budget
			}
		} else if budget != nil && (from == nil || from.meta == nil || !from.meta.hasRaw) {
			add(pair.Permission, errcode.InvalidMaxRedemptions, "Only token:raw supports max_redemptions.", "Remove max_redemptions from this pair and its defaults.")
			continue
		}
		policyStatus := cfg.CheckPairPolicy(item.approvalPair(), effectiveSigning)
		if policyStatus == config.PairPolicySigningUnconfigured {
			if pair.Permission == sshpolicy.PermSignTag {
				add(pair.Permission, errcode.PermissionDenied, "Tag signing is not configured.", "Ask the human to configure tag signing, or tag without signing.")
				continue
			}
			add(pair.Permission, errcode.PermissionDenied, "Commit signing is not configured.", "Ask the human to configure commit signing, or commit without signing.")
			continue
		}
		standing := policyStatus == config.PairPolicyStanding
		if policyStatus == config.PairPolicyDenied {
			if advice := advisePair(cfg, item.approvalPair()); advice.HasAlternative() {
				alt := NeedFor(pair, advice).Alternative
				suggestion := "Ask the human for it, or request the alternative instead."
				if alt != nil && alt.Standing {
					suggestion = "Ask the human for it, or use the standing alternative below (no bx add needed)."
				}
				if issue := add(pair.Permission, errcode.PermissionDenied, "Bxtion policy does not allow this pair.", suggestion); issue != nil {
					issue.Alternative = alt
				}
			} else {
				add(pair.Permission, errcode.PermissionDenied, "Bxtion policy does not allow this pair.", "Ask the human for it; no allowed pair serves the same purpose.")
			}
			continue
		}
		sourceIP := input.SourceIP
		if sourceIP == "" {
			sourceIP = req.SourceIP
		}
		if aws.IsPermission(pair.Permission) {
			tmpl := cfg.AWS.Templates[pair.Target.AWS.Template]
			effectiveIP := sourceIP
			if from != nil && from.meta != nil && from.meta.hasAgentSourceIP && !tmpl.EffectiveSourceIPFromAgent() {
				effectiveIP = ""
			}
			item.awsSourceIP, err = tmpl.ValidateAgentSourceIP(effectiveIP)
			if err != nil {
				if errors.Is(err, aws.ErrSourceIPRequired) {
					add(pair.Permission, errcode.SourceIPRequired, "This AWS template requires source_ip.", "Pass --source-ip <ip> or supply source_ip in the request.")
				} else {
					add(pair.Permission, errcode.InvalidSourceIP, "This source_ip does not match the AWS template's requirements.", "Check the template's source_ip_from_agent and source_ips fields in capabilities.")
				}
				continue
			}
		} else if sourceIP != "" && (from == nil || from.meta == nil || !from.meta.hasAWS) {
			add(pair.Permission, errcode.InvalidSourceIP, "Only aws:assume supports source_ip.", "Remove source_ip from this pair and its defaults.")
			continue
		}
		item.awsSourceIPs, item.rawDeliverable = derivedPairTerms(cfg, pair)
		lifetime, refresh := input.Lifetime, input.Refresh
		if lifetime == "" {
			lifetime = req.Lifetime
		}
		if refresh == nil {
			refresh = req.Refresh
		}
		lt := cfg.GrantLifetime(item.approvalPair())
		item.spec, err = parseGrantSpec(lifetime, refresh, lt)
		if errors.Is(err, errLifetimeExceedsMax) {
			suggestion := "Add the pair without --lifetime to get " + defaultTermText(lt) + "."
			if from != nil {
				suggestion = "Add the capability without --lifetime to get " + defaultTermText(lt) + "."
			}
			if issue := add(pair.Permission, errcode.LifetimeExceedsMaximum,
				"The requested lifetime exceeds this pair's maximum lifetime of "+grantval.FormatLifetime(lt.Max)+".",
				suggestion); issue != nil {
				if from != nil && from.meta != nil {
					alt := &GrantNeed{
						Permission: from.meta.ref.Name,
						Target:     from.meta.ref.Target,
						Capability: true,
					}
					if from.meta.hasRaw && budget != nil && *budget > 0 && *budget <= math.MaxInt32 {
						alt.MaxRedemptions = *budget
					}
					if from.meta.hasAgentSourceIP && sourceIP != "" {
						if addr, ipErr := aws.ParseAgentSourceIP(sourceIP); ipErr == nil {
							alt.SourceIP = addr.String()
						}
					}
					if alt.MaxRedemptions == 0 && alt.SourceIP == "" && len(from.meta.pairs) > 0 {
						allStanding := true
						for _, mp := range from.meta.pairs {
							ap := config.ApprovalPair{
								Pair:         mp,
								BranchPrefix: branchPrefix,
								AgentName:    agentName,
								Client:       client,
								Capability:   from.meta.ref,
							}
							if _, ok := cfg.StandingAccess(ap); !ok {
								allStanding = false
								break
							}
						}
						alt.Standing = allStanding
					}
					issue.Alternative = alt
				} else {
					_, plainStanding := cfg.StandingAccess(item.approvalPair())
					// The same pair as asked for.
					issue.Alternative = &GrantNeed{
						Permission:     pair.Permission,
						Target:         pair.Target.String(),
						SourceIP:       item.awsSourceIP,
						MaxRedemptions: item.maxRedemptions,
						Standing:       plainStanding && item.maxRedemptions == 0 && item.awsSourceIP == "",
					}
				}
			}
			continue
		}
		if err != nil {
			add(pair.Permission, errcode.InvalidLifetime, "The lifetime is invalid.", "Use default, never, or a positive duration up to 365d.")
			continue
		}
		// A lifetime, refresh or redemption limit asks for a grant with
		// those terms.
		item.standing = standing && lifetime == "" && refresh == nil && item.maxRedemptions == 0
		if standing && !item.standing && !cfg.IsAutoApproved(item.approvalPair()) && !cfg.HasApprover([]config.ApprovalPair{item.approvalPair()}) && !cfg.HasAutoPolicy(item.approvalPair()) {
			// An approval-free rule covers the pair only at use time (a
			// write rule covering the read); the terms ask for a grant,
			// and no rule with an approver can give one.
			add(pair.Permission, errcode.PermissionDenied,
				"Standing access covers this pair, but no rule with an approver covers it with --lifetime, --refresh or --max-redemptions.",
				"Use it without bx add (it is standing), or ask the human for it.")
			continue
		}
		if githubpolicy.IsPermission(pair.Permission) {
			item.slug = input.Target
			if j := strings.IndexAny(item.slug, "@# "); j >= 0 {
				item.slug = item.slug[:j]
			}
			key := repoSlug(pair)
			if other, ok := repos[key]; ok && other.slug != item.slug {
				for _, conflict := range []requestPair{other, item} {
					bad.addFor(conflict.index, conflict.pair.Permission, conflict.from, errcode.ConflictingRepo, "The batch spells this repository more than one way.", "Use the exact GitHub repository name in every pair.")
				}
			} else {
				repos[key] = item
			}
		}
		if old, duplicate := seen[pair]; duplicate {
			if !samePairTerms(old.pairWithSpec, item.pairWithSpec) {
				for _, conflict := range []requestPair{old, item} {
					bad.addFor(conflict.index, pair.Permission, conflict.from, errcode.ConflictingPair, "This pair has conflicting terms in the batch.", "Submit the canonical pair once with one set of terms.")
				}
			}
			continue
		}
		seen[pair] = item
		specs = append(specs, item)
	}
	return specs, bad
}

func (c *memoryCore) requestEvidence(ctx context.Context, specs []requestPair, cf *cloudflare.Manager, resolver githubpolicy.RepoIdentityResolver, bad *batchError) map[string]repoBinding {
	bindings := make(map[string]repoBinding)
	failures := make(map[string]error)
	for i, item := range specs {
		if ctx.Err() != nil {
			break
		}
		switch {
		case item.slug != "":
			key := repoSlug(item.pair)
			b, ok := bindings[key]
			if !ok {
				b.slug = item.slug
				var resolved githubpolicy.RepoIdentity
				resolved, failures[key] = c.resolveRepo(ctx, b.slug, resolver)
				b.id = resolved.ID
				bindings[key] = b
			}
			if b.id <= 0 {
				failure := failures[key]
				var limited *githubpolicy.RateLimitError
				switch cause, _ := RepositoryCauseOf(failure); cause {
				case RepositoryRateLimited:
					// GitHub refused the lookup for a rate limit:
					// the name may well be right.
					hint := "Run the same bx add again later."
					if errors.As(failure, &limited) {
						hint = fmt.Sprintf("Run the same bx add again after %s.", limited.RetryAfter)
						bad.retryAfter = max(bad.retryAfter, limited.RetryAfter)
					}
					bad.addFor(item.index, item.pair.Permission, item.from, errcode.RateLimited, "GitHub is rate limiting Bxtion's GitHub credential, so Bxtion could not verify the repository.", hint)
				case RepositoryMoved:
					bad.addFor(item.index, item.pair.Permission, item.from, errcode.RepositoryMoved, "GitHub reports that this repository was renamed or transferred.", "Request the repository under its current name.")
				case RepositoryNotFound:
					bad.addFor(item.index, item.pair.Permission, item.from, errcode.RepoNotFound,
						"GitHub repository "+b.slug+" was not found, or Bxtion's GitHub credential cannot access it.",
						"Check the exact owner and repository name; for a private repository, ask the human whether Bxtion's GitHub credential has access.")
				case RepositoryLookupRefused:
					bad.addFor(item.index, item.pair.Permission, item.from, errcode.UpstreamForbidden, "GitHub refused Bxtion's lookup of the repository: Bxtion's GitHub credential may lack access to it, or GitHub may be applying a secondary rate limit.",
						"Retrying immediately will not help. Wait a few minutes and retry once; if GitHub refuses again, ask the human.")
				default:
					bad.addFor(item.index, item.pair.Permission, item.from, errcode.UpstreamUnavailable,
						"Bxtion could not check GitHub repository "+b.slug+" with GitHub.", "Try again.")
				}
			}
		case item.pair.Target.Kind == grants.TargetCloudflare:
			resource, err := cf.ResolveGrantTarget(ctx, item.pair)
			if err != nil {
				code := errcode.UpstreamUnavailable
				if errors.Is(err, cloudflare.ErrScope) {
					code = errcode.InvalidPair
				}
				bad.addFor(item.index, item.pair.Permission, item.from, code, "Bxtion could not verify the Cloudflare scope and target.", "Check the scope and whether it takes a zone or account target.")
			} else {
				specs[i].cloudflareResource = resource
			}
		}
	}
	return bindings
}

// samePairTerms reports whether a and b have the same terms as the agent
// asked for them. A pending pair is resolved again under the config
// current at approval, so a default lifetime or refresh is not the same
// as an explicit one that equals it today: a reload could change the
// default. Comparing what was asked also makes a reload between two adds
// irrelevant. Refresh does not apply to a lifetime of never.
func samePairTerms(a, b pairWithSpec) bool {
	sameLifetime := (a.spec.lifetimeLabel == "default" && b.spec.lifetimeLabel == "default") ||
		(a.spec.lifetimeLabel != "default" && b.spec.lifetimeLabel != "default" && a.spec.accessDur == b.spec.accessDur)
	sameRefresh := a.spec.lifetimeLabel == "never" ||
		a.spec.refreshSet == b.spec.refreshSet && a.spec.askedRefresh == b.spec.askedRefresh
	return sameLifetime &&
		sameRefresh &&
		a.awsSourceIP == b.awsSourceIP &&
		a.maxRedemptions == b.maxRedemptions
}

func comparePairSpecs(a, b pairWithSpec) int {
	if n := cmp.Compare(a.pair.Permission, b.pair.Permission); n != 0 {
		return n
	}
	return cmp.Compare(a.pair.Target.String(), b.pair.Target.String())
}

func (c *memoryCore) activePendingLocked(s *sessionState, now time.Time) *pendingRequest {
	if s == nil {
		return nil
	}
	for _, pr := range s.pending {
		if pr.state == RequestPending && now.Before(pr.expiresAt) {
			return pr
		}
	}
	return nil
}

func needsEvidence(specs []requestPair) bool {
	for _, item := range specs {
		if item.slug != "" || item.pair.Target.Kind == grants.TargetCloudflare {
			return true
		}
	}
	return false
}

func hetznerWriteForDangerous(perm string) string {
	switch perm {
	case hetznerpolicy.PermHCloudDangerous:
		return hetznerpolicy.PermHCloudWrite
	case hetznerpolicy.PermHetznerStorageDangerous:
		return hetznerpolicy.PermHetznerStorageWrite
	default:
		return ""
	}
}

func (c *memoryCore) projectHetznerScopesLocked(s *sessionState, existing *pendingRequest, specs []requestPair, now time.Time) []grants.Pair {
	if !slices.ContainsFunc(specs, func(item requestPair) bool {
		return !item.standing && hetznerpolicy.IsPermission(item.pair.Permission)
	}) {
		return nil
	}
	var pending []pairWithSpec
	if existing != nil {
		pending = existing.pairSpecs
	}
	// A write named in the same add scopes a dangerous permission, also
	// when the write is standing access.
	var autoSpecs []requestPair
	for _, item := range specs {
		if item.standing || c.cfg.IsAutoApproved(item.approvalPair()) {
			autoSpecs = append(autoSpecs, item)
		}
	}
	// Immediate auto-grants derive scope only from live grants plus pairs being
	// granted now — never from unapproved pending or manual pairs.
	immediateScopePairs := c.scopePairsLocked(s, nil, autoSpecs, now)
	combinedScopePairs := c.scopePairsLocked(s, pending, specs, now)
	for i := range specs {
		if specs[i].standing || !hetznerpolicy.IsPermission(specs[i].pair.Permission) {
			continue
		}
		scopePairs := combinedScopePairs
		if c.cfg.IsAutoApproved(specs[i].approvalPair()) {
			scopePairs = immediateScopePairs
		}
		specs[i].scope = hetznerGrantScope(specs[i].pair, scopePairs)
	}
	return combinedScopePairs
}

func checkCombinedScopeConflicts(existing *pendingRequest, specs []requestPair, held []bool, combinedScopePairs []grants.Pair, bad *batchError) {
	if combinedScopePairs == nil {
		return
	}
	for i := range specs {
		if held[i] || !hetznerpolicy.IsPermission(specs[i].pair.Permission) {
			continue
		}
		if specs[i].scope != nil && len(specs[i].scope) == 0 {
			bad.addFor(specs[i].index, specs[i].pair.Permission, specs[i].from, errcode.ConflictingScope, "This dangerous permission does not overlap the write scope.", "Use the same project and scope label for the write and dangerous permissions.")
		}
	}
	if existing == nil {
		return
	}
	for _, ps := range existing.pairSpecs {
		writePerm := hetznerWriteForDangerous(ps.pair.Permission)
		if writePerm == "" {
			continue
		}
		if sc := hetznerGrantScope(ps.pair, combinedScopePairs); sc != nil && len(sc) == 0 {
			for i, item := range specs {
				if held[i] {
					continue
				}
				if item.pair.Permission == writePerm && item.pair.Target.Project == ps.pair.Target.Project && item.pair.Target.HasLabel {
					bad.addFor(item.index, item.pair.Permission, item.from, errcode.ConflictingScope, "This write scope does not overlap a pending dangerous permission.", "Use the same project and scope label for the write and dangerous permissions.")
				}
			}
		}
	}
}

func (c *memoryCore) checkRepoBindingsLocked(s *sessionState, existing *pendingRequest, specs []requestPair, bindings map[string]repoBinding, now time.Time) error {
	for _, item := range specs {
		if item.slug == "" {
			continue
		}
		key := repoSlug(item.pair)
		b, resolved := bindings[key]
		if !resolved || b.id <= 0 {
			continue
		}
		if s != nil {
			for _, gid := range s.grantOrder {
				g := s.grants[gid]
				if g == nil || g.isStanding() || !c.isGrantLiveLocked(g, now) {
					continue
				}
				if prev, ok := g.repoBindings[key]; ok && prev.id > 0 && prev.id != b.id {
					return &RepositoryIdentityChangedError{Repository: key, ExpectedID: prev.id, ActualID: b.id}
				}
			}
		}
		if existing != nil {
			if prev, ok := existing.repoBindings[key]; ok && prev.id > 0 && prev.id != b.id {
				return &RepositoryIdentityChangedError{Repository: key, ExpectedID: prev.id, ActualID: b.id, Pending: true}
			}
		}
	}
	return nil
}

func mergePendingSpecs(cfg *config.Config, existing *pendingRequest, incoming []requestPair, withIntent bool, client string, bad *batchError) ([]pairWithSpec, []requestPair, error) {
	existingByPair := make(map[grants.Pair]pairWithSpec, len(existing.pairSpecs))
	for _, ps := range existing.pairSpecs {
		existingByPair[ps.pair] = ps
	}
	for _, item := range incoming {
		if item.slug != "" {
			if prev, ok := existing.repoBindings[repoSlug(item.pair)]; ok && prev.slug != "" && prev.slug != item.slug {
				bad.addFor(item.index, item.pair.Permission, item.from, errcode.ConflictingRepo, "The request spells this repository more than one way.", "Use the exact GitHub repository name in every pair.")
			}
		}
	}
	var added []requestPair
	for _, item := range incoming {
		if old, dup := existingByPair[item.pair]; dup {
			// Compared as asked: the pending terms were resolved under the
			// config at their add, which a reload may have changed.
			if !samePairTerms(old, item.pairWithSpec) || (old.cloudflareResource != "" && item.cloudflareResource != "" && old.cloudflareResource != item.cloudflareResource) {
				bad.addFor(item.index, item.pair.Permission, item.from, errcode.ConflictingPair, "This pair conflicts with a pending pair in the current request.", "Clear the pending request with \"bx clear\" or match the pending pair's terms.")
			}
			continue
		}
		added = append(added, item)
	}
	if len(bad.issues) != 0 {
		return nil, nil, nil
	}
	merged := make([]pairWithSpec, 0, len(existing.pairSpecs)+len(added))
	merged = append(merged, existing.pairSpecs...)
	for _, item := range added {
		merged = append(merged, item.pairWithSpec)
	}
	if len(merged) > maxPairsPerRequest {
		return nil, nil, ErrTooManyPairs
	}
	slices.SortFunc(merged, comparePairSpecs)
	approvalPairs := make([]config.ApprovalPair, 0, len(merged))
	for _, ps := range merged {
		approvalPairs = append(approvalPairs, ps.approvalPair())
	}
	approverOK := false
	if withIntent {
		approverOK = cfg.HasApproverForIntentAndPairs(client, approvalPairs)
	} else {
		approverOK = cfg.HasApprover(approvalPairs)
	}
	if !approverOK {
		if len(incoming) == 0 {
			return nil, nil, &intentValidationError{
				code:    errcode.NoBatchApprover,
				status:  http.StatusForbidden,
				message: "No one can approve both the intent and the pending pairs in this request. Clear the pending request with \"bx clear\" first.",
			}
		}
		for _, item := range incoming {
			bad.addFor(item.index, item.pair.Permission, item.from, errcode.NoBatchApprover, "No one can approve all the pairs in this request.", "Clear the pending request with \"bx clear\" or ask Bxtion owner to update access.")
		}
		return nil, nil, nil
	}
	return merged, added, nil
}

func (c *memoryCore) recordAddLocked(identity Identity, recID string, entries []recordPairEntry, linked *pendingRequest, now time.Time) *requestRecord {
	c.recordSeq++
	rec := &requestRecord{
		id:          recID,
		seq:         c.recordSeq,
		principalID: identity.ID(),
		client:      identity.Client(),
		createdAt:   now,
		entries:     entries,
		pending:     linked,
	}
	c.retainRecordLocked(rec)
	c.setLatestLocked(identity, rec)
	return rec
}

func checkBatchApprover(cfg *config.Config, manual []requestPair, withIntent bool, client string, bad *batchError) {
	if len(manual) == 0 {
		return
	}
	pairs := make([]config.ApprovalPair, 0, len(manual))
	for _, item := range manual {
		pairs = append(pairs, item.approvalPair())
	}
	approverOK := false
	if withIntent {
		approverOK = cfg.HasApproverForIntentAndPairs(client, pairs)
	} else {
		approverOK = cfg.HasApprover(pairs)
	}
	if !approverOK {
		for _, item := range manual {
			bad.addFor(item.index, item.pair.Permission, item.from, errcode.NoBatchApprover, "No one can approve all the pairs in this batch.", "Request these pairs separately or ask Bxtion owner to update access.")
		}
	}
}

func (c *memoryCore) RequestAccess(ctx context.Context, req RequestAccessInput) (*RequestAccessResult, error) {
	id := req.Identity.ID()
	c.mu.Lock()
	if err := c.checkIdentityLocked(req.Identity, c.now().UTC()); err != nil {
		c.mu.Unlock()
		return nil, err
	}
	fence, err := c.captureRequestFenceLocked(id, req.Identity.peer, true)
	c.mu.Unlock()
	if err != nil {
		return nil, err
	}
	defer c.dropRequestFence(id, fence, true)
	return c.requestAccess(ctx, req, fence)
}

func (c *memoryCore) requestAccess(ctx context.Context, req RequestAccessInput, fence *requestFence) (*RequestAccessResult, error) {
	id := req.Identity.ID()
	c.mu.Lock()
	if err := c.checkIdentityLocked(req.Identity, c.now().UTC()); err != nil {
		c.mu.Unlock()
		return nil, err
	}
	if c.operations[id] != fence {
		c.mu.Unlock()
		return nil, errOperationFenced
	}
	cfg, catalog, cf, resolver := c.cfg, c.catalog, c.cf, c.repoResolver
	signingConfigured := c.signingPubKey != ""
	c.mu.Unlock()

	if len(req.Pairs) == 0 && req.Intent == nil {
		return nil, errEmptyRequest
	}
	if len(req.Pairs) > maxPairsPerRequest {
		return nil, ErrTooManyPairs
	}
	var normalizedIntentText string
	var intentSpec pairGrantSpec
	if req.Intent != nil {
		if len(req.Intent.Text) > MaxIntentBytes {
			return nil, &intentValidationError{code: errcode.InvalidInput, status: http.StatusBadRequest, message: fmt.Sprintf("Intent text must be at most %d bytes (16 KiB).", MaxIntentBytes)}
		}
		var err error
		normalizedIntentText, err = termtext.NormalizeIntentText(req.Intent.Text)
		if err != nil {
			return nil, &intentValidationError{code: errcode.InvalidInput, status: http.StatusBadRequest, message: err.Error() + "."}
		}
		if !cfg.HasIntentApprover(req.Identity.Client()) {
			return nil, &intentValidationError{code: errcode.PermissionDenied, status: http.StatusForbidden, message: "No auto-approval rules are configured for this client."}
		}
		intentSpec, err = parseIntentSpec(req.Intent.Lifetime, req.Intent.Refresh, cfg.IntentLifetime(req.Identity.Client()))
		if err != nil {
			return nil, &intentValidationError{code: errcode.InvalidLifetime, status: http.StatusBadRequest, message: err.Error()}
		}
	}
	if req.Lifetime != "" && !validLifetime(req.Lifetime) {
		return nil, errInvalidDefaultLifetime
	}
	if req.SourceIP != "" {
		if _, err := aws.ParseAgentSourceIP(req.SourceIP); err != nil {
			return nil, errInvalidDefaultIP
		}
	}

	if req.MaxRedemptions != nil && (*req.MaxRedemptions <= 0 || *req.MaxRedemptions > math.MaxInt32) {
		return nil, errInvalidDefaultRedemptions
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(fence.ctx, cancel)
	defer stop()

	specs, bad := validatePairs(req, cfg, catalog, signingConfigured)
	// Check batch eligibility before looking up targets. Existing coverage may
	// satisfy some pairs; confirm that coverage against evidence at commit.
	if len(bad.issues) == 0 && needsEvidence(specs) {
		c.mu.Lock()
		now := c.now().UTC()
		if err := c.checkIdentityLocked(req.Identity, now); err != nil {
			c.mu.Unlock()
			return nil, err
		}
		if cfg != c.cfg || c.operations[id] != fence {
			c.mu.Unlock()
			return nil, errOperationFenced
		}
		s := c.active[id]
		if s != nil && !c.pruneSessionLocked(s, now) {
			s = nil
		}
		existing := c.activePendingLocked(s, now)
		if req.Intent != nil {
			if existing != nil && existing.intent != nil {
				if existing.intent.text != normalizedIntentText || !sameIntentTerms(existing.intent.spec, intentSpec) {
					return nil, &intentValidationError{
						code:    errcode.ConflictingPair,
						status:  http.StatusConflict,
						message: "This pending request already includes a different intent. Clear the pending request with \"bx clear\" first.",
					}
				}
			} else if c.countSessionIntentsLocked(s, now) >= MaxIntentsPerIdentity {
				return nil, &intentValidationError{
					code:    errcode.LimitReached,
					status:  http.StatusTooManyRequests,
					message: "Too many active or pending intents for this identity.",
				}
			}
		}
		// Preflight Hetzner scope check avoids provider evidence lookups for
		// doomed adds; the commit-time check under the lock is authoritative.
		combinedScopePairs := c.projectHetznerScopesLocked(s, existing, specs, now)
		heldFlags := make([]bool, len(specs))
		var manual []requestPair
		for i, item := range specs {
			if item.standing {
				heldFlags[i] = true
				continue
			}
			if s != nil {
				if h, _ := c.requestCoverageLocked(s, item.pairWithSpec, now, 0); h != nil {
					heldFlags[i] = true
					continue
				}
			}
			if cfg.IsAutoApproved(item.approvalPair()) {
				continue
			}
			// Rule 158: pairs submitted alongside a pending intent are NOT
			// auto-decided; they go to the human together with the intent.
			if req.Intent == nil {
				if it, _, _, _, _ := c.findEligibleIntentLocked(s, item.approvalPair(), item.pairWithSpec, now); it != nil {
					continue
				}
			}
			if !cfg.HasApprover([]config.ApprovalPair{item.approvalPair()}) {
				bad.addFor(item.index, item.pair.Permission, item.from, errcode.PermissionDenied,
					"This pair uses automatic approval and requires an active approved intent.",
					"Create and get an intent approved with \"bx intent\", or ask the human for access.")
				continue
			}
			manual = append(manual, item)
		}
		checkCombinedScopeConflicts(existing, specs, heldFlags, combinedScopePairs, bad)
		withIntent := req.Intent != nil || (existing != nil && existing.intent != nil)
		if len(bad.issues) == 0 {
			if len(manual) > 0 && existing != nil {
				if _, _, err := mergePendingSpecs(cfg, existing, manual, withIntent, req.Identity.Client(), bad); err != nil {
					c.unlock()
					return nil, err
				}
			} else {
				checkBatchApprover(cfg, manual, withIntent, req.Identity.Client(), bad)
			}
		}
		c.unlock()
	}
	var bindings map[string]repoBinding
	if len(bad.issues) == 0 {
		bindings = c.requestEvidence(ctx, specs, cf, resolver, bad)
	}

	c.mu.Lock()
	defer c.unlock()
	now := c.now().UTC()
	if err := c.checkIdentityLocked(req.Identity, now); err != nil {
		return nil, err
	}
	if cfg != c.cfg || c.operations[id] != fence {
		return nil, errOperationFenced
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(bad.issues) != 0 {
		return nil, bad
	}
	s := c.active[id]
	if s != nil && !c.pruneSessionLocked(s, now) {
		s = nil
	}
	existing := c.activePendingLocked(s, now)
	if req.Intent != nil {
		if existing != nil && existing.intent != nil {
			if existing.intent.text != normalizedIntentText || !sameIntentTerms(existing.intent.spec, intentSpec) {
				return nil, &intentValidationError{
					code:    errcode.ConflictingPair,
					status:  http.StatusConflict,
					message: "This pending request already includes a different intent. Clear the pending request with \"bx clear\" first.",
				}
			}
		} else if c.countSessionIntentsLocked(s, now) >= MaxIntentsPerIdentity {
			return nil, &intentValidationError{
				code:    errcode.LimitReached,
				status:  http.StatusTooManyRequests,
				message: "Too many active or pending intents for this identity.",
			}
		}
	}
	heldGrants := make([]*grantState, len(specs))
	heldFlags := make([]bool, len(specs))
	outcomes := make([]PairOutcome, len(specs))
	refreshPrechecks := func() error {
		// A pair on a stored secret needs the secret to exist: the reference
		// is the only thing the agent can present. The refusal says nothing
		// else about it.
		for _, item := range specs {
			if item.pair.Target.Kind == grants.TargetStoredSecret && c.stored[item.pair.Target.Secret] == nil {
				bad.add(item.index, item.pair.Permission, errcode.StoredMissing, "No stored secret matches this reference.", "Check the reference with the agent that stored the secret.")
			}
		}
		if len(bad.issues) != 0 {
			return bad
		}
		if err := c.checkRepoBindingsLocked(s, existing, specs, bindings, now); err != nil {
			return err
		}
		// Authoritative commit-time Hetzner scope check under the lock (re-runs
		// after any evidence or decider lookup that released c.mu).
		combinedScopePairs := c.projectHetznerScopesLocked(s, existing, specs, now)
		for i, item := range specs {
			heldGrants[i] = nil
			heldFlags[i] = false
			binding := bindings[repoSlug(item.pair)]
			outcomes[i] = PairOutcomeNew
			if item.standing {
				heldFlags[i] = true
				outcomes[i] = PairOutcomeStanding
				continue
			}
			if s != nil {
				if held, extends := c.requestCoverageLocked(s, item.pairWithSpec, now, binding.id); held != nil {
					heldGrants[i] = held
					heldFlags[i] = true
					outcomes[i] = PairOutcomeHeld
				} else if extends != nil {
					outcomes[i] = PairOutcomeExtension
				}
			}
		}
		checkCombinedScopeConflicts(existing, specs, heldFlags, combinedScopePairs, bad)
		if len(bad.issues) != 0 {
			return bad
		}
		return nil
	}
	if err := refreshPrechecks(); err != nil {
		return nil, err
	}

	res := &RequestAccessResult{Status: RequestApproved, Outcomes: make([]RequestPairResult, len(specs))}
	entries := make([]recordPairEntry, len(specs))
	autoIntentMeta := make(map[int]autoDecisionGrantMeta)
	clampedSpecs := make(map[int]pairGrantSpec)
	for attempt := 0; attempt < 2; attempt++ {
		bad.issues = nil
		clear(autoIntentMeta)
		clear(clampedSpecs)
		prevHeld := slices.Clone(heldFlags)
		needReeval := false
		didUnlock := false
		for i, item := range specs {
			if item.standing || heldGrants[i] != nil || cfg.IsAutoApproved(item.approvalPair()) {
				continue
			}
			// Rule 158: pairs in the same request as a pending intent are NOT
			// auto-decided; they go to the human with the intent.
			if req.Intent != nil {
				if !cfg.HasApprover([]config.ApprovalPair{item.approvalPair()}) {
					bad.addFor(item.index, item.pair.Permission, item.from, errcode.PermissionDenied,
						"This pair uses automatic approval and requires an active approved intent.",
						"Create and get an intent approved with \"bx intent\", or ask the human for access.")
				}
				continue
			}
			oc, err := c.decideExplicitPairLocked(ctx, req.Identity, fence, cfg, &s, item.pairWithSpec, bindings[repoSlug(item.pair)], &now)
			if err != nil {
				return nil, err
			}
			if oc.unlocked {
				didUnlock = true
			}
			switch oc.kind {
			case autoOutcomeHeld:
				heldGrants[i] = oc.grant
				heldFlags[i] = true
				outcomes[i] = PairOutcomeHeld
			case autoOutcomeApproved:
				autoIntentMeta[i] = oc.meta
				clampedSpecs[i] = oc.clampedSpec
			case autoOutcomeStale:
				needReeval = true
			case autoOutcomeNoIntent:
				if !cfg.HasApprover([]config.ApprovalPair{item.approvalPair()}) {
					bad.addFor(item.index, item.pair.Permission, item.from, errcode.PermissionDenied,
						"This pair uses automatic approval and requires an active approved intent.",
						"Create and get an intent approved with \"bx intent\", or ask the human for access.")
				}
			case autoOutcomeDenied:
				if oc.policy.Fallback == config.AutoFallbackRefuse || !cfg.HasApprover([]config.ApprovalPair{item.approvalPair()}) {
					if oc.rateLimited {
						secs := max(1, int((oc.retryAfter+time.Second-1)/time.Second))
						bad.addFor(item.index, item.pair.Permission, item.from, errcode.LimitReached,
							fmt.Sprintf("Automatic decider is rate limited, retry after %d s.", secs),
							"Wait and retry, or ask the human to approve manually.")
					} else {
						bad.addFor(item.index, item.pair.Permission, item.from, errcode.PermissionDenied,
							"Automatic decision did not approve this pair and policy does not allow human escalation.",
							"Ask the human to review your intent or approve the pair manually.")
					}
				}
			}
			if needReeval {
				break
			}
		}
		if didUnlock {
			existing = c.activePendingLocked(s, now)
			// L1 & L2: re-run stored-secret existence, repo bindings, Hetzner
			// scope projection/conflicts, and held coverage after any unlock.
			preBad := &batchError{}
			origBad := bad
			bad = preBad
			preErr := refreshPrechecks()
			bad = origBad
			if preErr != nil {
				if preErr == preBad {
					bad.issues = append(preBad.issues, bad.issues...)
					return nil, bad
				}
				return nil, preErr
			}
			for i, item := range specs {
				if heldGrants[i] != nil {
					delete(autoIntentMeta, i)
					delete(clampedSpecs, i)
				} else if prevHeld[i] && !item.standing && !cfg.IsAutoApproved(item.approvalPair()) {
					// A previously-held grant ended while c.mu was unlocked;
					// re-evaluate so this pair is decided cleanly.
					needReeval = true
				}
			}
		}
		// B1: right before issuing any grants, re-verify EVERY auto-approved
		// pair (cached and freshly decided) under the single lock acquisition.
		if !needReeval && !c.validateAutoBatchLocked(s, specs, autoIntentMeta, clampedSpecs, now) {
			needReeval = true
		}
		if needReeval {
			clear(autoIntentMeta)
			clear(clampedSpecs)
			if attempt == 0 {
				continue
			}
			return nil, ErrConfigChanged
		}
		// Rule 101: a capability is granted as one atomic set. If any non-standing,
		// non-held member of a capability was not auto-approved, demote every
		// auto-intent member of that capability so it escalates together (or fails
		// together if any member cannot escalate).
		capIncomplete := make(map[*capabilityMeta]bool)
		for i, item := range specs {
			if item.from == nil || item.from.meta == nil || item.standing || heldGrants[i] != nil {
				continue
			}
			_, intentAuto := autoIntentMeta[i]
			if !cfg.IsAutoApproved(item.approvalPair()) && !intentAuto {
				capIncomplete[item.from.meta] = true
			}
		}
		if len(capIncomplete) > 0 {
			for i, item := range specs {
				if item.from != nil && capIncomplete[item.from.meta] {
					delete(autoIntentMeta, i)
					delete(clampedSpecs, i)
				}
			}
		}
		if len(bad.issues) != 0 {
			return nil, bad
		}
		for i, cs := range clampedSpecs {
			specs[i].spec = cs
		}
		break
	}

	var auto, manual []int
	for i, item := range specs {
		binding := bindings[repoSlug(item.pair)]
		if item.standing {
			entries[i] = recordPairEntry{kind: DispositionStanding, spec: item.pairWithSpec, repoBinding: binding, outcome: outcomes[i]}
			continue
		}
		if held := heldGrants[i]; held != nil {
			specs[i].pairWithSpec = c.effectiveGrantSpecLocked(held, item.pair)
			heldBinding := binding
			if heldBinding.id == 0 && heldBinding.slug == "" {
				heldBinding = held.repoBindings[repoSlug(item.pair)]
			}
			entries[i] = recordPairEntry{
				kind:        DispositionHeld,
				spec:        specs[i].pairWithSpec,
				repoBinding: heldBinding,
				outcome:     PairOutcomeHeld,
				grantID:     held.id,
			}
			if res.Lifetime == "" {
				res.Lifetime, res.Refresh = held.lifetime, held.refreshable
			} else if res.Lifetime != held.lifetime {
				res.Lifetime = "mixed"
			}
			res.Refresh = res.Refresh && held.refreshable
			res.ExpiresAt = earliestDeadline(res.ExpiresAt, held.expiry())
			res.Pairs = append(res.Pairs, item.pair)
			continue
		}
		_, intentAuto := autoIntentMeta[i]
		if cfg.IsAutoApproved(item.approvalPair()) || intentAuto {
			auto = append(auto, i)
			entries[i] = recordPairEntry{
				kind:        DispositionGrantedNow,
				spec:        item.pairWithSpec,
				repoBinding: binding,
				outcome:     outcomes[i],
			}
		} else {
			manual = append(manual, i)
			entries[i] = recordPairEntry{
				kind:        DispositionSentForApproval,
				spec:        item.pairWithSpec,
				repoBinding: binding,
				outcome:     outcomes[i],
			}
		}
	}
	if len(auto) == 0 && len(manual) == 0 && req.Intent == nil {
		if err := gwcompat.Check(ctx); err != nil {
			return nil, err
		}
		recID, err := c.allocateRequestIDLocked(id, now)
		if err != nil {
			return nil, err
		}
		c.cleanupEvictedIDLocked(recID, now)
		rec := c.recordAddLocked(req.Identity, recID, entries, nil, now)
		if s != nil {
			res.SessionID = s.id
		}
		res.RequestID = rec.id
		res.AlreadyGranted = true
		res.Outcomes = c.recordPairResultsLocked(s, rec, now)
		return res, nil
	}
	byCanonicalPair := func(i, j int) int {
		a, b := specs[i].pair, specs[j].pair
		if n := cmp.Compare(a.Permission, b.Permission); n != 0 {
			return n
		}
		return cmp.Compare(a.Target.String(), b.Target.String())
	}
	slices.SortFunc(auto, byCanonicalPair)
	slices.SortFunc(manual, byCanonicalPair)
	approvalPairs := make([]grants.Pair, 0, len(manual))
	manualItems := make([]requestPair, 0, len(manual))
	for _, i := range manual {
		approvalPairs = append(approvalPairs, specs[i].pair)
		manualItems = append(manualItems, specs[i])
	}
	hasPendingIntent := req.Intent != nil || (existing != nil && existing.intent != nil)
	var mergedSpecs []pairWithSpec
	var addedManual []requestPair
	if (len(manual) > 0 || req.Intent != nil) && existing != nil {
		var err error
		mergedSpecs, addedManual, err = mergePendingSpecs(cfg, existing, manualItems, hasPendingIntent, req.Identity.Client(), bad)
		if err != nil {
			return nil, err
		}
	} else {
		checkBatchApprover(cfg, manualItems, hasPendingIntent, req.Identity.Client(), bad)
	}
	if len(bad.issues) != 0 {
		return nil, bad
	}

	if s != nil {
		if s.grantCount()+len(auto) > maxLiveGrantsPerIdentity {
			return nil, errLiveGrantLimit
		}
	}

	if err := gwcompat.Check(ctx); err != nil {
		return nil, err
	}

	// Generate every ID before creating a slot or installing any grant.
	grantIDs := make([]string, len(auto))
	for i := range grantIDs {
		gid, err := generateRandomID("gr_")
		if err != nil {
			return nil, err
		}
		grantIDs[i] = gid
	}
	var newIntentID string
	if req.Intent != nil && (existing == nil || existing.intent == nil) {
		var err error
		newIntentID, err = generateRandomID("int_")
		if err != nil {
			return nil, err
		}
	}
	recID, err := c.allocateRequestIDLocked(id, now)
	if err != nil {
		return nil, err
	}
	var reqNonce, pendingGeneration string
	if existing == nil && (len(manual) > 0 || req.Intent != nil) {
		reqNonce, err = generateRandomID("")
		if err != nil {
			return nil, err
		}
		pendingGeneration, err = generateRandomID("")
		if err != nil {
			return nil, err
		}
	}
	purpose := slotForPending
	if len(auto) != 0 {
		purpose = slotForGrant
	}
	if s == nil {
		var err error
		s, err = c.startSlotLocked(req.Identity, now, purpose)
		if err != nil {
			return nil, err
		}
	} else if !s.countedSlot {
		// Promoting a zero-grant SSH-only slot into max_sessions must check
		// the client's grant/pending slot budget. Once promoted, it remains in
		// max_sessions until the slot ends rather than shifting back into the
		// SSH-only pool.
		if err := c.checkSlotCapacityLocked(s.client, purpose, now); err != nil {
			return nil, err
		}
		s.countedSlot = true
	} else if purpose == slotForPending && len(s.grants) == 0 && len(s.pending) == 0 {
		// A counted slot whose last grant ended while an SSH cert kept it alive
		// still holds a max_sessions slot, so adding a pending request checks
		// only the pending-only cap without double-counting the slot.
		if err := c.checkPendingCapLocked(s.client, now); err != nil {
			return nil, err
		}
	}

	res.SessionID = s.id
	res.Pairs, res.ExpiresAt, res.Lifetime, res.Refresh = nil, time.Time{}, "", true
	for j, i := range auto {
		item := specs[i]
		gid := grantIDs[j]
		var g *grantState
		if meta, isIntent := autoIntentMeta[i]; isIntent {
			if meta.fromCache {
				c.auditAutoDecisionLocked(s.id, s.client, meta.intentID, item.pair.Permission, item.pair.Target.String(), meta.deciderName, DecidedByCache, AutoDecisionApprove, meta.model, meta.confidence, "")
			}
			g = c.installAutoIntentGrantLocked(s, item.pairWithSpec, bindings[repoSlug(item.pair)], gid, meta, now)
		} else {
			gCtx, gCancel := context.WithCancel(s.ctx)
			g = &grantState{
				id: gid, repoBindings: bindingsForPairs(bindings, []grants.Pair{item.pair}),
				branchPrefix:          s.principal.BranchPrefix(),
				agentName:             s.principal.Name(),
				client:                s.client,
				capability:            item.capability,
				capabilityDescription: item.capabilityDescription,
				capabilityPairs:       slices.Clone(item.capabilityPairs),
				capabilityDefID:       item.capabilityDefID,
				sessionID:             s.id, pairs: []grants.Pair{item.pair}, approvedBy: "policy:none",
				hetznerScope: item.scope, cloudflareResource: item.cloudflareResource,
				lifetime: item.spec.lifetimeLabel, accessDuration: item.spec.accessDur, maxLifetime: item.spec.maxDur,
				maxRedemptions: item.maxRedemptions, rawRemaining: item.maxRedemptions,
				approvedAt: now, refreshable: item.spec.refresh, autoApproved: true, ctx: gCtx, cancel: gCancel,
			}
			if aws.IsPermission(item.pair.Permission) {
				g.awsLease = aws.NewLease(item.pair.Target.AWS, item.awsSourceIP)
			}
			s.grants[gid] = g
			s.grantOrder = append(s.grantOrder, gid)
			c.indexGrantLocked(s, g)
			c.scheduleGrantExpiryLocked(g, now)
			c.queueInfoLocked("grant_auto_approved", append(append([]any{"session", s.id, "grant", gid, "client", s.client}, g.termLogArgs()...), g.capabilityLogArgs()...)...)
			if t := item.pair.Target; t.Kind == grants.TargetStoredSecret {
				// Who an approval-free rule shared what with; never the
				// description or value. The agent triggers it, so it goes to
				// the client's own log ring, not the operator ring.
				owner := ""
				if stored := c.stored[t.Secret]; stored != nil {
					owner = stored.creatorID
				}
				c.queueInfoLocked("stored_secret_auto_shared", "session", s.id, "grant", gid,
					"permission", item.pair.Permission, "ref", t.Secret, "owner", owner,
					"principal_id", s.principal.ID(), "actor", "policy:none", "client", s.client)
			}
		}

		entries[i].grantID = gid
		if j == 0 {
			res.GrantID, res.Lifetime = gid, g.lifetime
		} else if res.Lifetime != g.lifetime {
			res.Lifetime = "mixed"
		}
		res.Refresh = res.Refresh && g.refreshable
		res.ExpiresAt = earliestDeadline(res.ExpiresAt, g.expiry())
		res.AutoGrantedPairs = append(res.AutoGrantedPairs, item.pair)
	}
	if len(manual) == 0 && req.Intent == nil {
		c.cleanupEvictedIDLocked(recID, now)
		rec := c.recordAddLocked(req.Identity, recID, entries, nil, now)
		res.RequestID = rec.id
		res.GrantedImmediately = true
		res.Pairs = res.AutoGrantedPairs
		res.Outcomes = c.recordPairResultsLocked(s, rec, now)
		return res, nil
	}

	setIntentResult := func(pi *pendingIntent) {
		if pi == nil {
			return
		}
		res.IntentID = pi.intentID
		res.IntentLifetime = grantval.FormatLifetime(pi.spec.accessDur)
		if pi.spec.maxDur > 0 {
			res.IntentMaxLifetime = grantval.FormatLifetime(pi.spec.maxDur)
		}
		res.IntentRefresh = pi.spec.refresh
	}

	if existing != nil {
		newPairs := make([]grants.Pair, 0, len(manualItems))
		for _, item := range manualItems {
			newPairs = append(newPairs, item.pair)
		}
		newBindings := bindingsForPairs(bindings, newPairs)
		nextBindings := maps.Clone(existing.repoBindings)
		if nextBindings == nil {
			nextBindings = make(map[string]repoBinding, len(newBindings))
		}
		for k, b := range newBindings {
			nextBindings[k] = b
		}

		nextPairs := make([]grants.Pair, len(mergedSpecs))
		var lifetime string
		refresh := false
		privateRead := false
		if len(mergedSpecs) > 0 {
			lifetime = mergedSpecs[0].spec.lifetimeLabel
			for i, ps := range mergedSpecs {
				nextPairs[i] = ps.pair
				privateRead = privateRead || githubpolicy.IsPrivateRead(ps.pair.Permission)
				refresh = refresh || ps.spec.refresh
				if lifetime != ps.spec.lifetimeLabel {
					lifetime = "mixed"
				}
			}
		} else if existing.intent != nil {
			lifetime = grantval.FormatLifetime(existing.intent.spec.accessDur)
			refresh = existing.intent.spec.refresh
		}

		addedIntent := false
		if req.Intent != nil && existing.intent == nil {
			existing.intent = &pendingIntent{
				intentID: newIntentID,
				text:     normalizedIntentText,
				spec:     intentSpec,
			}
			addedIntent = true
			if len(mergedSpecs) == 0 {
				lifetime = grantval.FormatLifetime(intentSpec.accessDur)
				refresh = intentSpec.refresh
			}
		}

		existing.pairs = nextPairs
		existing.pairSpecs = mergedSpecs
		existing.repoBindings = nextBindings
		existing.lifetime = lifetime
		existing.refresh = refresh
		existing.privateRead = privateRead

		if len(addedManual) > 0 || addedIntent {
			c.queueInfoLocked("request_updated", "session", s.id, "request", existing.id)
		}
		c.cleanupEvictedIDLocked(recID, now)
		rec := c.recordAddLocked(req.Identity, recID, entries, existing, now)
		res.Status, res.RequestID, res.PendingID = RequestPending, rec.id, existing.id
		res.ApproveURL = c.approvalURLLocked(existing.id)
		res.Pairs, res.Lifetime, res.Refresh, res.ExpiresAt = existing.pairs, existing.lifetime, existing.refresh, existing.expiresAt
		setIntentResult(existing.intent)
		res.Outcomes = c.recordPairResultsLocked(s, rec, now)
		return res, nil
	}

	principal := req.Identity.principal()
	var pendingIt *pendingIntent
	if req.Intent != nil {
		pendingIt = &pendingIntent{
			intentID: newIntentID,
			text:     normalizedIntentText,
			spec:     intentSpec,
		}
	}
	var prLifetime string
	var prRefresh bool
	if len(manual) > 0 {
		prLifetime = specs[manual[0]].spec.lifetimeLabel
	} else if pendingIt != nil {
		prLifetime = grantval.FormatLifetime(pendingIt.spec.accessDur)
		prRefresh = pendingIt.spec.refresh
	}
	reqExpiry := earliestDeadline(now.Add(c.cfg.Requests.EffectiveExpiry()), s.deadline)
	pr := &pendingRequest{
		identity:     enrollmentView(principal, principal.NotAfter(), c.identityDeadlineLocked(principal, now)),
		id:           recID,
		nonce:        reqNonce,
		generation:   pendingGeneration,
		principalID:  id,
		sessionID:    s.id,
		intent:       pendingIt,
		repoBindings: bindingsForPairs(bindings, approvalPairs), pairs: approvalPairs,
		lifetime: prLifetime, refresh: prRefresh, state: RequestPending,
		// The approval window is fixed when the request is created: later
		// adds and reloads do not move it, so the expires_at gw printed
		// stays true.
		createdAt: now, expiresAt: reqExpiry, done: make(chan struct{}),
	}
	for _, i := range manual {
		item := specs[i]
		pr.pairSpecs = append(pr.pairSpecs, item.pairWithSpec)
		pr.privateRead = pr.privateRead || githubpolicy.IsPrivateRead(item.pair.Permission)
		pr.refresh = pr.refresh || item.spec.refresh
		if pr.lifetime != item.spec.lifetimeLabel {
			pr.lifetime = "mixed"
		}
	}
	c.cleanupEvictedIDLocked(recID, now)
	c.scheduleRequestExpiryLocked(s, pr, now)
	s.pending[recID], c.pendingByID[recID] = pr, pr
	s.nextPendingExpiry = earliestDeadline(s.nextPendingExpiry, pr.expiresAt)
	c.scheduleSlotExpiryLocked(s, now)
	rec := c.recordAddLocked(req.Identity, recID, entries, pr, now)

	if pendingIt != nil {
		c.queueInfoLocked("request_created", "session", s.id, "request", recID, "intent", pendingIt.intentID, "client", s.client)
	} else {
		c.queueInfoLocked("request_created", "session", s.id, "request", recID)
	}
	res.Status, res.RequestID, res.PendingID = RequestPending, rec.id, pr.id
	res.ApproveURL = c.approvalURLLocked(pr.id)
	res.Pairs, res.Lifetime, res.Refresh, res.ExpiresAt = pr.pairs, pr.lifetime, pr.refresh, pr.expiresAt
	setIntentResult(pr.intent)
	res.Outcomes = c.recordPairResultsLocked(s, rec, now)
	return res, nil
}

func (c *memoryCore) scheduleRequestExpiryLocked(s *sessionState, pr *pendingRequest, now time.Time) {
	pr.expiryTimer = time.AfterFunc(max(0, pr.expiresAt.Sub(now)), func() {
		c.mu.Lock()
		defer c.unlock()
		if c.closed {
			return
		}
		now := c.now().UTC()
		if pr.state == RequestPending && now.Before(pr.expiresAt) {
			c.scheduleRequestExpiryLocked(s, pr, now)
			return
		}
		c.expirePendingIfDueLocked(pr, now)
		if c.sessionsByID[s.id] == s {
			c.pruneSessionLocked(s, now)
		}
	})
}

// allocateRequestIDLocked picks an unused short request ID without mutating any
// history or pending state; past-grace entries are cleaned only at commit.
func (c *memoryCore) allocateRequestIDLocked(owner string, now time.Time) (string, error) {
	gen := c.newRequestID
	if gen == nil {
		gen = requestid.Generate
	}
	for range maxRequestIDAttempts {
		id, err := gen()
		if err != nil {
			return "", err
		}
		if pr := c.pendingByID[id]; pr != nil && !c.pendingPastGraceLocked(pr, now) {
			continue
		}
		if rec := c.recordsByID[id]; rec != nil && !c.recordPastGraceLocked(rec, now) {
			continue
		}
		if latest := c.latestByID[id]; latest != nil && latest.principalID != owner {
			continue
		}
		return id, nil
	}
	return "", errRequestIDCollision
}

func (c *memoryCore) cleanupEvictedIDLocked(id string, now time.Time) {
	if pr := c.pendingByID[id]; pr != nil && c.pendingPastGraceLocked(pr, now) {
		c.removeTerminalLocked(pr)
	}
	if rec := c.recordsByID[id]; rec != nil && c.recordPastGraceLocked(rec, now) {
		c.removeRecordLocked(rec)
	}
}

func (c *memoryCore) approvalURLLocked(id string) string {
	return c.cfg.StatusPage.EffectiveBaseURL() + "/approve/" + id
}

type clearPendingResult struct {
	CanceledRequestIDs []string `json:"canceled_request_ids"`
}

func (c *memoryCore) clearPending(ctx context.Context, identity Identity) (clearPendingResult, error) {
	c.mu.Lock()
	defer c.unlock()
	now := c.now().UTC()
	if err := c.checkIdentityLocked(identity, now); err != nil {
		return clearPendingResult{}, err
	}
	if err := ctx.Err(); err != nil {
		return clearPendingResult{}, err
	}
	if err := gwcompat.Check(ctx); err != nil {
		return clearPendingResult{}, err
	}
	owner := identity.ID()
	res := clearPendingResult{CanceledRequestIDs: []string{}}
	s := c.active[owner]
	if s == nil || !c.pruneSessionLocked(s, now) {
		return res, nil
	}
	for _, pr := range s.pending {
		c.markPendingTerminalLocked(pr, RequestCanceled, reasonClearedByIdentity, now)
		c.queueInfoLocked("request_cancelled", "session", s.id, "request", pr.id, "reason", reasonClearedByIdentity.String())
		res.CanceledRequestIDs = append(res.CanceledRequestIDs, pr.id)
	}
	slices.Sort(res.CanceledRequestIDs)
	c.pruneSessionLocked(s, now)
	return res, nil
}
