package credservice

import (
	"cmp"
	"context"
	"errors"
	"math"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/rot256/agent-oidc-gateway/internal/aws"
	"github.com/rot256/agent-oidc-gateway/internal/cloudflare"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/enroll"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/grants/grantval"
	"github.com/rot256/agent-oidc-gateway/internal/gwcompat"
	"github.com/rot256/agent-oidc-gateway/internal/hcloudproxy/hetznerpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/requestid"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
)

const (
	maxLiveGrantsPerIdentity  = 512
	maxPendingPerIdentity     = 64
	maxSubmissionsPerIdentity = 4
	maxRequestIDAttempts      = 64
)

var (
	errLiveGrantLimit            = errors.New("identity live grant limit reached")
	errPendingLimit              = errors.New("identity pending request limit reached")
	errSubmissionLimit           = errors.New("identity submission limit reached")
	errInvalidDefaultLifetime    = errors.New("invalid defaults.lifetime")
	errInvalidDefaultRedemptions = errors.New("invalid defaults.max_redemptions")
	errInvalidDefaultIP          = errors.New("invalid defaults.source_ip")
	errEmptyRequest              = errors.New("at least one pair is required")
	errInvalidReason             = errors.New("invalid request reason")
	errActiveLimit               = errors.New("client active identity limit reached")
	errOperationFenced           = errors.New("access changed during the request")
	errRequestIDCollision        = errors.New("request ID collision retry limit exceeded")
)

var awsPermission = grantval.PermissionCapability{
	Permission: "aws:assume", TargetFormat: "TEMPLATE[@EXACT-RESOURCE-ARN]", Description: "Assume a configured AWS role.",
}

// PairIssue identifies a rejected input by its zero-based position. It does not
// echo unvalidated input, which can include a credential pasted in error.
type PairIssue struct {
	Index      int    `json:"index"`
	Code       string `json:"code"`
	Message    string `json:"message"`
	Usage      string `json:"usage,omitempty"`
	Suggestion string `json:"suggestion,omitempty"`
}

type batchError struct {
	issues []PairIssue
}

func (e *batchError) Error() string { return "The batch was rejected. See the listed pairs." }

// RequestPairResult describes the terms of a requested or live pair.
type RequestPairResult struct {
	Permission           string     `json:"permission"`
	Target               string     `json:"target"`
	RepoFullName         string     `json:"repo_full_name,omitempty"`
	RepoID               int64      `json:"repo_id,omitempty"`
	SourceIP             string     `json:"source_ip,omitempty"`
	MaxRedemptions       int        `json:"max_redemptions,omitempty"`
	RemainingRedemptions *int       `json:"remaining_redemptions,omitempty"`
	Lifetime             string     `json:"lifetime"`
	AccessDuration       string     `json:"access_duration,omitempty"`
	Refresh              bool       `json:"refresh"`
	Scope                *[]string  `json:"scope,omitempty"`
	Outcome              string     `json:"outcome,omitempty"`
	GrantID              string     `json:"grant_id,omitempty"`
	ExpiresAt            *time.Time `json:"expires_at,omitempty"`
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
		SourceIP: ps.awsSourceIP, MaxRedemptions: ps.maxRedemptions, Lifetime: ps.spec.lifetimeLabel, Refresh: ps.spec.refresh,
	}
	if ps.spec.accessDur != 0 {
		res.AccessDuration = ps.spec.accessDur.String()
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

func liveGrantResult(s *sessionState, g *grantState, pair grants.Pair) RequestPairResult {
	res := pairResult(pairWithSpec{
		pair: pair, awsSourceIP: g.awsSourceIP(), scope: g.hetznerScope, maxRedemptions: g.maxRedemptions,
		spec: pairGrantSpec{lifetimeLabel: g.lifetime, accessDur: g.accessDuration, refresh: g.refreshable},
	})
	b := g.repoBindings[repoSlug(pair)]
	res.RepoFullName, res.RepoID = b.slug, b.id
	res.GrantID = g.id
	res.RemainingRedemptions = g.remainingRawBudget()
	res.ExpiresAt = deadlinePointer(earliestDeadline(g.expiry(), s.deadline))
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
	slug  string
}

func pairUsage(permission string) string {
	switch {
	case permission == githubpolicy.PermContentsWrite:
		return permission + " OWNER/REPO@<branch-pattern>[ delete] | OWNER/REPO@tag:<tag-pattern>[ delete][ update]"
	case githubpolicy.IsPermission(permission):
		return permission + " OWNER/REPO"
	case aws.IsPermission(permission):
		return "aws:assume TEMPLATE[@EXACT-RESOURCE-ARN]"
	case permission == sshpolicy.PermSignCommit:
		return "sign:commit (empty target)"
	case strings.HasPrefix(permission, "ssh:"):
		return "ssh:BOX:ACCOUNT[:exec] [BOX]"
	case permission == secretpolicy.PermTokenRaw:
		return "token:raw SECRET"
	case permission == secretpolicy.PermTokenUse:
		return "token:use NAME@https://HOST[:PORT]"
	case cloudflare.IsPermission(permission):
		return "cloudflare:SCOPE ZONE|account"
	case hetznerpolicy.IsPermission(permission):
		for _, row := range hetznerpolicy.PermissionCapabilities() {
			if row.Permission == permission {
				return row.Permission + " " + row.TargetFormat
			}
		}
	}
	return "permission and target from GET /gw/v1/capabilities"
}

func (e *batchError) add(index int, permission, code, message, suggestion string) {
	for _, issue := range e.issues {
		if issue.Index == index && issue.Code == code {
			return
		}
	}
	e.issues = append(e.issues, PairIssue{
		Index: index, Code: code, Message: message, Usage: pairUsage(permission), Suggestion: suggestion,
	})
}

func validatePairs(req RequestAccessInput, cfg *config.Config, catalog *grants.Catalog, signingConfigured bool) ([]requestPair, *batchError) {
	bad := &batchError{}
	specs := make([]requestPair, 0, len(req.Pairs))
	seen := make(map[grants.Pair]requestPair)
	repos := make(map[string]requestPair)
	agentName := req.Identity.principal().Name()
	branchPrefix := req.Identity.principal().BranchPrefix()

	type expandedInput struct {
		index int
		input PairInput
	}
	expanded := make([]expandedInput, 0, len(req.Pairs))
	for i, input := range req.Pairs {
		if input.Permission == githubpolicy.PermRead {
			if _, err := grants.ParsePair(githubpolicy.PermRead, input.Target, catalog); err != nil {
				bad.add(i, input.Permission, "invalid_pair", "The permission or target does not match the catalog.", "Use the permission and target format shown in capabilities.")
				continue
			}
			for _, readPerm := range githubpolicy.ReadPermissions() {
				cp := input
				cp.Permission = readPerm
				expanded = append(expanded, expandedInput{index: i, input: cp})
			}
			continue
		}
		if input.Permission == githubpolicy.PermContentsWrite {
			if rewritten, ok := githubpolicy.ExpandLegacyBareWriteTarget(input.Target, agentName); ok {
				input.Target = rewritten
			}
		}
		expanded = append(expanded, expandedInput{index: i, input: input})
	}

	for _, entry := range expanded {
		i, input := entry.index, entry.input
		pair, err := grants.ParsePair(input.Permission, input.Target, catalog)
		if err != nil {
			var remPerm *githubpolicy.RemovedPermissionError
			var remOpt *githubpolicy.RemovedRuleOptionError
			switch {
			case errors.As(err, &remPerm):
				bad.add(i, input.Permission, "removed_permission", remPerm.Error(), remPerm.Replacement)
			case errors.As(err, &remOpt):
				bad.add(i, input.Permission, "removed_option", remOpt.Error(), remOpt.Replacement)
			default:
				bad.add(i, input.Permission, "invalid_pair", "The permission or target does not match the catalog.", "Use the permission and target format shown in capabilities.")
			}
			continue
		}
		if req.public && pair.Permission == sshpolicy.PermSignCommit && !signingConfigured {
			bad.add(i, pair.Permission, "permission_denied", "Commit signing is not configured.", "Ask the gateway owner to configure commit signing.")
			continue
		}
		item := requestPair{
			pairWithSpec: pairWithSpec{
				pair:         pair,
				branchPrefix: branchPrefix,
				agentName:    agentName,
			},
			index: i,
		}
		budget := input.MaxRedemptions
		if budget == nil {
			budget = req.MaxRedemptions
		}
		if pair.Permission == secretpolicy.PermTokenRaw {
			item.rawDeliverable = true
			if budget != nil {
				if *budget <= 0 || *budget > math.MaxInt32 {
					bad.add(i, pair.Permission, "invalid_max_redemptions", "The redemption limit must be a positive integer up to 2147483647.", "Omit max_redemptions to request unlimited redemptions.")
					continue
				}
				item.maxRedemptions = *budget
			}
		} else if budget != nil {
			bad.add(i, pair.Permission, "invalid_max_redemptions", "Only token:raw supports max_redemptions.", "Remove max_redemptions from this pair and its defaults.")
			continue
		} else if pair.Permission == secretpolicy.PermTokenUse {
			item.rawDeliverable = cfg.Secrets[pair.Target.Secret].Raw
		}
		if !cfg.IsAutoApproved(item.approvalPair()) && !cfg.HasApprover([]config.ApprovalPair{item.approvalPair()}) {
			if cfg.ForbidsAutoApproval(pair) {
				bad.add(i, pair.Permission, "permission_denied", "This AWS template needs a human approver or an operator-set source_ips limit.", "Ask the gateway owner to review the AWS template.")
			} else {
				bad.add(i, pair.Permission, "permission_denied", "Gateway policy does not allow this pair.", "Choose an allowed target or ask the gateway owner for access.")
			}
			continue
		}
		sourceIP := input.SourceIP
		if sourceIP == "" {
			sourceIP = req.SourceIP
		}
		if aws.IsPermission(pair.Permission) {
			tmpl := cfg.AWS.Templates[pair.Target.AWS.Template]
			item.awsSourceIP, err = tmpl.ValidateAgentSourceIP(sourceIP)
			if err != nil {
				if errors.Is(err, aws.ErrSourceIPRequired) {
					bad.add(i, pair.Permission, "source_ip_required", "This AWS template requires source_ip.", "Pass --source-ip <ip> or supply source_ip in the request.")
				} else {
					bad.add(i, pair.Permission, "invalid_source_ip", "This source_ip does not match the AWS template's requirements.", "Check the template's source_ip_from_agent and source_ips fields in capabilities.")
				}
				continue
			}
			item.awsSourceIPs = tmpl.CanonicalSourceIPs()
		} else if sourceIP != "" {
			bad.add(i, pair.Permission, "invalid_source_ip", "Only aws:assume supports source_ip.", "Remove source_ip from this pair and its defaults.")
			continue
		}
		lifetime, refresh := input.Lifetime, input.Refresh
		if lifetime == "" {
			lifetime = req.Lifetime
		}
		if refresh == nil {
			refresh = req.Refresh
		}
		item.spec, err = parseGrantSpec(lifetime, refresh, cfg.Lifetimes.Access.Std())
		if err != nil {
			bad.add(i, pair.Permission, "invalid_lifetime", "The lifetime is invalid.", "Use default, never, or a positive duration up to 365d.")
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
					bad.add(conflict.index, conflict.pair.Permission, "conflicting_repo", "The batch spells this repository more than one way.", "Use the exact GitHub repository name in every pair.")
				}
			} else {
				repos[key] = item
			}
		}
		if old, duplicate := seen[pair]; duplicate {
			if old.spec.accessDur != item.spec.accessDur || old.spec.refresh != item.spec.refresh ||
				(old.spec.lifetimeLabel == "default") != (item.spec.lifetimeLabel == "default") ||
				old.awsSourceIP != item.awsSourceIP || old.maxRedemptions != item.maxRedemptions {
				for _, conflict := range []requestPair{old, item} {
					bad.add(conflict.index, pair.Permission, "conflicting_pair", "This pair has conflicting terms in the batch.", "Submit the canonical pair once with one set of terms.")
				}
			}
			continue
		}
		seen[pair] = item
		specs = append(specs, item)
	}
	batch := make([]pairWithSpec, len(specs))
	for i, item := range specs {
		batch[i] = item.pairWithSpec
	}
	for i := range specs {
		specs[i].scope = hetznerGrantScope(specs[i].pair, batch)
		item := specs[i]
		if item.scope != nil && len(item.scope) == 0 {
			bad.add(item.index, item.pair.Permission, "conflicting_scope", "This dangerous permission does not overlap the write scope in the batch.", "Use the same project and scope label for the write and dangerous permissions.")
		}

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
				b.defaultBranch = resolved.DefaultBranch
				bindings[key] = b
			}
			if b.id <= 0 {
				code := "upstream_unavailable"
				if errors.Is(failures[key], githubpolicy.ErrRepoNotFound) {
					code = "invalid_repository"
				}
				bad.add(item.index, item.pair.Permission, code, "The gateway could not verify the repository.", "Check the exact GitHub repository name and try again.")
			}
		case item.pair.Target.Kind == grants.TargetCloudflare:
			resource, err := cf.ResolveGrantTarget(ctx, item.pair)
			if err != nil {
				code := "upstream_unavailable"
				if errors.Is(err, cloudflare.ErrScope) {
					code = "invalid_pair"
				}
				bad.add(item.index, item.pair.Permission, code, "The gateway could not verify the Cloudflare scope and target.", "Check the scope and whether it takes a zone or account target.")
			} else {
				specs[i].cloudflareResource = resource
			}
		}
	}
	return bindings
}

func validReason(reason string) bool {
	return len(reason) <= 500 && utf8.ValidString(reason) && !strings.ContainsFunc(reason, func(r rune) bool {
		return unicode.IsControl(r) || unicode.Is(unicode.Cf, r)
	})
}

func checkBatchApprover(cfg *config.Config, manual []requestPair, bad *batchError) {
	if len(manual) == 0 {
		return
	}
	pairs := make([]config.ApprovalPair, 0, len(manual))
	for _, item := range manual {
		pairs = append(pairs, item.approvalPair())
	}
	if !cfg.HasApprover(pairs) {
		for _, item := range manual {
			bad.add(item.index, item.pair.Permission, "no_batch_approver", "No one can approve all the pairs in this batch.", "Request these pairs separately or ask the gateway owner to update access.")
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

	if len(req.Pairs) == 0 {
		return nil, errEmptyRequest
	}
	if len(req.Pairs) > maxPairsPerRequest {
		return nil, ErrTooManyPairs
	}
	if !validReason(req.Reason) {
		return nil, errInvalidReason
	}
	if req.Lifetime != "" {
		if _, err := parseGrantSpec(req.Lifetime, req.Refresh, cfg.Lifetimes.Access.Std()); err != nil {
			return nil, errInvalidDefaultLifetime
		}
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
	if len(bad.issues) == 0 {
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
		var manual []requestPair
		for _, item := range specs {
			if cfg.IsAutoApproved(item.approvalPair()) {
				continue
			}
			if s != nil {
				if h, _ := c.requestCoverageLocked(s, item.pairWithSpec, now, 0); h != nil {
					continue
				}
			}
			manual = append(manual, item)
		}
		checkBatchApprover(cfg, manual, bad)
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

	res := &RequestAccessResult{Status: RequestApproved, Outcomes: make([]RequestPairResult, len(specs))}
	var auto, manual []int
	for i, item := range specs {
		itemResult := pairResult(item.pairWithSpec)
		binding := bindings[repoSlug(item.pair)]
		itemResult.RepoFullName, itemResult.RepoID = binding.slug, binding.id
		itemResult.Outcome = "new"
		if s != nil {
			held, extends := c.requestCoverageLocked(s, item.pairWithSpec, now, binding.id)
			if held != nil {
				itemResult = liveGrantResult(s, held, item.pair)
				itemResult.Outcome = "held"
				res.Outcomes[i] = itemResult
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
			if extends != nil {
				itemResult.Outcome = "extension"
			}
		}
		res.Outcomes[i] = itemResult
		if cfg.IsAutoApproved(item.approvalPair()) {
			auto = append(auto, i)
		} else {
			manual = append(manual, i)
		}
	}
	if len(auto) == 0 && len(manual) == 0 {
		if err := gwcompat.Check(ctx); err != nil {
			return nil, err
		}
		res.SessionID, res.AlreadyGranted = s.id, true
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
	checkBatchApprover(cfg, manualItems, bad)
	if len(bad.issues) != 0 {
		return nil, bad
	}

	if s != nil {
		if len(s.grants)+len(auto) > maxLiveGrantsPerIdentity {
			return nil, errLiveGrantLimit
		}
		if len(manual) != 0 && len(s.pending) >= maxPendingPerIdentity {
			return nil, errPendingLimit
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
	var reqID, reqNonce string
	if len(manual) != 0 {
		var err error
		reqID, err = c.allocateRequestIDLocked()
		if err != nil {
			return nil, err
		}
		reqNonce, err = generateRandomID("")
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
		gCtx, gCancel := context.WithCancel(s.ctx)
		g := &grantState{
			id: gid, repoBindings: bindingsForPairs(bindings, []grants.Pair{item.pair}),
			branchPrefix: s.principal.BranchPrefix(),
			agentName:    s.principal.Name(),
			sessionID:    s.id, pairs: []grants.Pair{item.pair}, approvedBy: "policy:none",
			hetznerScope: item.scope, cloudflareResource: item.cloudflareResource,
			lifetime: item.spec.lifetimeLabel, accessDuration: item.spec.accessDur,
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

		res.Outcomes[i].GrantID = gid
		res.Outcomes[i].RemainingRedemptions = g.remainingRawBudget()
		res.Outcomes[i].ExpiresAt = deadlinePointer(earliestDeadline(g.expiry(), s.deadline))
		if j == 0 {
			res.GrantID, res.Lifetime = gid, g.lifetime
		} else if res.Lifetime != g.lifetime {
			res.Lifetime = "mixed"
		}
		res.Refresh = res.Refresh && g.refreshable
		res.ExpiresAt = earliestDeadline(res.ExpiresAt, g.expiry())
		res.AutoGrantedPairs = append(res.AutoGrantedPairs, item.pair)
		c.queueInfoLocked("grant_auto_approved", "session", s.id, "grant", gid, "client", s.client)
	}
	if len(manual) == 0 {
		res.GrantedImmediately = true
		res.Pairs = res.AutoGrantedPairs
		return res, nil
	}

	principal := req.Identity.principal()
	pr := &pendingRequest{
		identity:     enrollmentView(principal, principal.NotAfter(), c.identityDeadlineLocked(principal, now)),
		id:           reqID,
		nonce:        reqNonce,
		principalID:  id,
		sessionID:    s.id,
		repoBindings: bindingsForPairs(bindings, approvalPairs), pairs: approvalPairs,
		lifetime: specs[manual[0]].spec.lifetimeLabel, state: RequestPending, agentReason: req.Reason,
		createdAt: now, expiresAt: now.Add(requestExpiryDuration), done: make(chan struct{}),
		outcomes: slices.Clone(res.Outcomes),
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
	c.scheduleRequestExpiryLocked(s, pr, now)
	s.pending[reqID], c.pendingByID[reqID] = pr, pr
	s.nextPendingExpiry = earliestDeadline(s.nextPendingExpiry, pr.expiresAt)

	c.queueInfoLocked("request_created", "session", s.id, "request", reqID)
	res.Status, res.RequestID = RequestPending, reqID
	res.ApproveURL = c.approvalURLLocked(reqID)
	res.Pairs, res.Lifetime, res.Refresh, res.ExpiresAt = pr.pairs, pr.lifetime, pr.refresh, pr.expiresAt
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

func (c *memoryCore) allocateRequestIDLocked() (string, error) {
	gen := c.newRequestID
	if gen == nil {
		gen = requestid.Generate
	}
	for range maxRequestIDAttempts {
		id, err := gen()
		if err != nil {
			return "", err
		}
		if _, exists := c.pendingByID[id]; !exists {
			return id, nil
		}
	}
	return "", errRequestIDCollision
}

func (c *memoryCore) approvalURLLocked(id string) string {
	return c.cfg.StatusPage.EffectiveBaseURL() + "/approve/" + id
}
