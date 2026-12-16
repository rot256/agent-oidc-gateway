package credservice

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/agentpki"
	"github.com/rot256/agent-oidc-gateway/internal/aws"
	"github.com/rot256/agent-oidc-gateway/internal/bearer"
	"github.com/rot256/agent-oidc-gateway/internal/enroll"
	"github.com/rot256/agent-oidc-gateway/internal/errcode"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/gwcompat"
)

const routeAWSCredentials = "/gw/v1/aws/credentials"

var (
	errAWSUnknownTemplate    = errors.New("unknown AWS template")
	errAWSSourceIPRequired   = errors.New("AWS source IP required")
	errAWSInvalidSourceIP    = errors.New("invalid AWS source IP")
	errAWSUnexpectedSourceIP = errors.New("unexpected AWS source IP")
	// errAWSStandingTarget asks the caller to fetch for the one target
	// standing access names.
	errAWSStandingTarget = errors.New("standing AWS target")
)

type awsCredentialsInput struct {
	Target   string `json:"target"`
	SourceIP string `json:"source_ip,omitempty"`
}

func (c *memoryCore) serveAWSCredentials(w http.ResponseWriter, r *http.Request, identity Identity) int {
	var in awsCredentialsInput
	if status := readControlJSON(w, r, &in); status != 0 {
		return status
	}
	var pair grants.Pair
	var err error
	all := in.Target == ""
	if !all {
		pair, err = grants.ParsePair(aws.Permission, in.Target, nil)
		if err != nil {
			return writeControlError(w, http.StatusBadRequest, errcode.InvalidTarget, "Use an AWS template or a template with an exact resource ARN.", nil)
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()
	c.mu.Lock()
	vendor := c.awsVendor
	var sessionID, clientName string
	if s := c.active[identity.ID()]; s != nil {
		sessionID = s.id
		clientName = s.client
	}
	var members []*grantState
	var union *awsUnionVend
	var ip string
	if all {
		members, union, err = c.awsUnionLocked(ctx, identity, in.SourceIP, bearer.PeerIP(bearer.RequestContext(r)))
		if errors.Is(err, errAWSStandingTarget) {
			// No live grant or record: the one target that standing
			// access names, if there is exactly one.
			pair, all = grants.Pair{Permission: aws.Permission, Target: grants.Target{Kind: grants.TargetAWS, AWS: c.standingAWSTargetLocked(identity.Client())}}, false
			in.Target, err = pair.Target.AWS.String(), nil
		}
	}
	if !all {
		var g *grantState
		g, ip, err = c.awsGrantLocked(ctx, identity, pair, in.SourceIP, bearer.PeerIP(bearer.RequestContext(r)))
		if err == nil {
			err = gwcompat.Check(ctx)
			members = []*grantState{g}
		}
	}
	var need *GrantNeed
	if !all && errors.Is(err, ErrAccessDenied) {
		n := c.needLocked(identity.principal(), pair)
		n.SourceIP = ip
		need = &n
	}
	reported := c.reportedAWSSourceIPLocked(members)
	c.unlock()
	if err != nil {
		return writeAWSError(w, need, members, err)
	}

	// Any withdrawn member cancels the wait for the lease and the STS calls.
	for _, g := range members {
		defer context.AfterFunc(g.ctx, cancel)()
	}
	lease, vendID := members[0].awsLease, members[0].id
	if union != nil {
		lease, err = union.lease()
		if err != nil {
			return writeAWSError(w, nil, members, err)
		}
		vendID = union.id
	}
	w.Header().Set("Content-Type", "application/json")
	var body []byte
	vendCtx := aws.WithAuditCaller(ctx, sessionID, clientName)
	audit, err := vendor.Vend(vendCtx, lease, vendID, func(result *aws.Credentials, policyEnd time.Time) (time.Time, error) {
		var prepared []byte
		if result != nil {
			// Prepare the response before the final clock and authority check.
			wire := *result
			wire.ReportedSourceIP = reported
			var err error
			prepared, err = wire.MarshalWireJSON()
			if err != nil {
				return time.Time{}, err
			}
		}
		c.mu.Lock()
		defer c.mu.Unlock()
		now := c.now().UTC()
		if err := c.checkIdentityLocked(identity, now); err != nil {
			return time.Time{}, err
		}
		s := c.active[identity.ID()]
		if s == nil || !now.Before(s.deadline) || now.Before(s.minLeafStart) {
			return time.Time{}, errOperationFenced
		}
		if all {
			if !slices.Equal(members, c.liveAWSGrantsLocked(s, now)) {
				return time.Time{}, errOperationFenced
			}
		} else {
			g := members[0]
			if s.grants[g.id] != g || !c.isGrantLiveLocked(g, now) {
				return time.Time{}, errOperationFenced
			}
		}
		if err := ctx.Err(); err != nil {
			return time.Time{}, err
		}
		deadline := earliestDeadline(identity.principal().NotAfter(), s.deadline)
		for _, g := range members {
			// Extend idle grants only once delivery is committed.
			deadline = earliestDeadline(deadline, g.expiryOnUse(now))
		}
		if result != nil {
			if policyEnd.After(deadline) || !now.Before(result.Expiration) {
				return time.Time{}, errOperationFenced
			}
			for _, g := range members {
				g.use(s, now)
			}
			c.usage.record("aws_sts", now)
			c.usage.record("aws_access_key", now)
			body = prepared
		}
		return deadline, nil
	})
	if audit != nil {
		defer audit()
	}
	if err != nil {
		return writeAWSError(w, nil, members, err)
	}
	// The response is committed under the authority lock above. The transport
	// and audit sink can block and must run outside that lock.
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(http.StatusOK)
	if _, err := w.Write(body); err == nil {
		// Write can buffer a small JSON body until the handler returns.
		// Send it before the issuance or request audit can block.
		_ = http.NewResponseController(w).Flush()
	}
	return http.StatusOK
}

// writeAWSError writes err as an agent-facing AWS error. need names the
// exact grant a missing-grant error lacks, when the agent selected one.
func writeAWSError(w http.ResponseWriter, need *GrantNeed, members []*grantState, err error) int {
	var unavailable *aws.Unavailable
	var durationErr *aws.AssumeRoleDurationError
	if errors.As(err, &unavailable) && unavailable.RetryAfter > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(unavailable.RetryAfter))
	}
	switch {
	case errors.Is(err, errAWSUnknownTemplate):
		return writeControlError(w, http.StatusBadRequest, errcode.InvalidTarget, "Unknown AWS template. Check capabilities for configured templates.", nil)
	case errors.Is(err, errAWSSourceIPRequired):
		return writeControlError(w, http.StatusBadRequest, errcode.SourceIPRequired, "This AWS template binds credentials to your public source IP. Supply source_ip.", nil)
	case errors.Is(err, errAWSUnexpectedSourceIP):
		return writeControlError(w, http.StatusBadRequest, errcode.InvalidSourceIP, "Omit source_ip for this AWS template.", nil)
	case errors.Is(err, errAWSInvalidSourceIP):
		return writeControlError(w, http.StatusBadRequest, errcode.InvalidSourceIP, "This source_ip does not match the AWS template's requirements. Check capabilities for source_ip_from_agent and source_ips.", nil)
	case errors.Is(err, ErrAccessDenied) && need == nil:
		return writeControlError(w, http.StatusForbidden, errcode.GrantMissing, "Request an AWS grant before fetching credentials.", nil)
	case errors.Is(err, ErrAccessDenied):
		return writeControlProblem(w, http.StatusForbidden, apiProblem{
			Code: errcode.GrantMissing, Message: "Request this exact AWS grant before fetching credentials.",
			Need: []GrantNeed{*need},
		})
	case errors.Is(err, aws.ErrClockSkew):
		return writeControlError(w, http.StatusConflict, errcode.GrantExpiring, "Not enough time remains to issue AWS credentials because the Baxter clock is skewed relative to AWS. Check the Baxter clock or request a longer grant.", nil)
	case errors.Is(err, aws.ErrGrantExpiring):
		return writeControlError(w, http.StatusConflict, errcode.GrantExpiring, "Not enough time remains to issue AWS credentials. Request a longer grant or check your certificate and enrollment expiry.", nil)
	case errors.Is(err, aws.ErrUnionTemplate), errors.Is(err, aws.ErrUnionSourceIP):
		return writeAWSConflict(w, errcode.AWSTargetRequired, err.Error()+".", members)
	case errors.Is(err, aws.ErrUnionPolicySize):
		return writeAWSConflict(w, errcode.AWSPolicyTooLarge, "The combined AWS policy exceeds the STS policy size limit (2,048 characters or AWS's packed limit).", members)
	case errors.As(err, &durationErr):
		return writeControlError(w, http.StatusBadGateway, errcode.UpstreamUnavailable, durationErr.Error()+".", nil)
	case unavailable != nil:
		return writeControlError(w, http.StatusBadGateway, errcode.UpstreamUnavailable, "AWS did not issue credentials. Try again later.", nil)
	default:
		return writeOperationError(w, err)
	}
}

func writeAWSConflict(w http.ResponseWriter, code errcode.Code, message string, members []*grantState) int {
	// Each target is at most 512 bytes. Even with both display text and
	// structured candidates, 64 choices fit within the client's 256 KiB cap.
	const maxCandidates = 64
	candidates := make([]awsCredentialsInput, 0, len(members))
	for _, g := range members {
		candidates = append(candidates, awsCredentialsInput{Target: g.awsLease.Target.String(), SourceIP: g.awsSourceIP()})
	}
	slices.SortFunc(candidates, func(a, b awsCredentialsInput) int {
		if order := cmp.Compare(a.Target, b.Target); order != 0 {
			return order
		}
		return cmp.Compare(a.SourceIP, b.SourceIP)
	})
	candidates = slices.Compact(candidates)
	omitted := max(0, len(candidates)-maxCandidates)
	candidates = candidates[:len(candidates)-omitted]
	options := make([]string, 0, len(candidates))
	for _, sel := range candidates {
		option := sel.Target
		if sel.SourceIP != "" {
			option += " (BX_AWS_SOURCE_IP=" + sel.SourceIP + ")"
		}
		options = append(options, option)
	}
	message += " Set BX_AWS_TARGET to one of " + strings.Join(options, ", ") + "."
	if omitted > 0 {
		message += fmt.Sprintf(" Run bx caps --full to see all live grants (%d more choices).", omitted)
	}
	return writeControlProblem(w, http.StatusConflict, apiProblem{Code: code, Candidates: candidates, OmittedCandidates: omitted, Message: message})
}

type awsUnionVend struct {
	members []*grantState
	id      string
	lease   func() (*aws.Lease, error)
}

func (c *memoryCore) awsUnionLocked(ctx context.Context, identity Identity, sourceIP string, peer netip.Addr) ([]*grantState, *awsUnionVend, error) {
	now := c.now().UTC()
	if err := c.checkIdentityLocked(identity, now); err != nil {
		return nil, nil, err
	}
	var members []*grantState
	s := c.active[identity.ID()]
	if s != nil && c.pruneSessionLocked(s, now) {
		members = c.liveAWSGrantsLocked(s, now)
	}
	// With no live grant or record, standing access names the target. A
	// source IP sent without a target is for the one target standing
	// access names, or for the records the selection combines.
	if len(members) == 0 || sourceIP != "" && !slices.ContainsFunc(members, isBoundStandingAWS) {
		if (c.standingAWSTargetLocked(identity.Client()) != aws.Target{}) {
			return nil, nil, errAWSStandingTarget
		}
		if len(members) != 0 {
			return nil, nil, errAWSUnexpectedSourceIP
		}
		return nil, nil, ErrAccessDenied
	}
	if slices.ContainsFunc(members, isBoundStandingAWS) {
		var err error
		if members, err = c.rebindStandingAWSLocked(s, identity, members, sourceIP, peer, now); err != nil {
			return nil, nil, err
		}
		if len(members) == 0 {
			return nil, nil, ErrAccessDenied
		}
	}
	if err := gwcompat.Check(ctx); err != nil {
		return nil, nil, err
	}
	if len(members) == 1 {
		return members, nil, nil
	}
	if s.awsUnion == nil || !slices.Equal(s.awsUnion.members, members) {
		leases := make([]*aws.Lease, 0, len(members))
		memberIDs := make([]string, 0, len(members))
		hash := sha256.New()
		for _, g := range members {
			leases = append(leases, g.awsLease)
			memberIDs = append(memberIDs, g.id)
			_, _ = hash.Write([]byte(g.id))
		}
		vendor := c.awsVendor
		s.awsUnion = &awsUnionVend{
			members: members,
			id:      "gr_union-" + hex.EncodeToString(hash.Sum(nil)),
			lease:   sync.OnceValues(func() (*aws.Lease, error) { return vendor.NewUnionLease(leases, memberIDs) }),
		}
	}
	return members, s.awsUnion, nil
}

// reportedAWSSourceIPLocked returns the address gw reported that the
// standing records among members are bound to, or empty when none is.
func (c *memoryCore) reportedAWSSourceIPLocked(members []*grantState) string {
	if c.cfg.AWS.SourceIP == aws.SourceIPPeer {
		return ""
	}
	for _, g := range members {
		if isBoundStandingAWS(g) {
			return g.awsSourceIP()
		}
	}
	return ""
}

// isBoundStandingAWS reports whether g is a standing AWS record bound to the
// identity's source IP.
func isBoundStandingAWS(g *grantState) bool {
	return g.isStanding() && g.awsLease != nil && g.awsSourceIP() != ""
}

// rebindStandingAWSLocked resolves the identity's current source IP for the
// standing records among members, as every use does, and binds them to it:
// the address is checked against each record's template, records bound to
// another address are revoked and, while standing access still covers their
// target, replaced by records bound to the current one. It returns the live
// AWS grants and records afterwards.
func (c *memoryCore) rebindStandingAWSLocked(s *sessionState, identity Identity, members []*grantState, reported string, peer netip.Addr, now time.Time) ([]*grantState, error) {
	ip, err := c.currentAWSSourceIPLocked(identity, reported, peer)
	if err != nil {
		return nil, err
	}
	var stale []*grantState
	for _, g := range members {
		if !isBoundStandingAWS(g) {
			continue
		}
		template, ok := c.cfg.AWS.Templates[g.awsLease.Target.Template]
		if !ok {
			return nil, errAWSUnknownTemplate
		}
		if _, err := template.ValidateAgentSourceIP(ip); err != nil {
			return nil, errAWSInvalidSourceIP
		}
		if g.awsSourceIP() != ip {
			stale = append(stale, g)
		}
	}
	c.adoptAWSSourceIPLocked(identity, ip)
	for _, g := range stale {
		if st, ok := c.cfg.StandingAccess(standingTerms(identity.principal(), g.standing.Pair)); ok {
			if _, err := c.addStandingLocked(s, st, repoBinding{}, "", ip, now); err != nil {
				return nil, err
			}
		}
	}
	return c.liveAWSGrantsLocked(s, now), nil
}

func (c *memoryCore) liveAWSGrantsLocked(s *sessionState, now time.Time) []*grantState {
	type selector struct {
		target aws.Target
		ip     string
	}
	best := make(map[selector]*grantState)
	for _, id := range s.grantOrder {
		g := s.grants[id]
		if g != nil && g.awsLease != nil && c.isGrantLiveLocked(g, now) {
			key := selector{g.awsLease.Target, g.awsSourceIP()}
			if preferredGrant(g, best[key]) {
				best[key] = g
			}
		}
	}
	return slices.SortedFunc(maps.Values(best), func(a, b *grantState) int {
		return cmp.Compare(a.id, b.id)
	})
}

func (c *memoryCore) awsGrantLocked(ctx context.Context, identity Identity, pair grants.Pair, sourceIP string, peer netip.Addr) (*grantState, string, error) {
	now := c.now().UTC()
	if err := c.checkIdentityLocked(identity, now); err != nil {
		return nil, "", err
	}
	target := pair.Target.AWS
	template, ok := c.cfg.AWS.Templates[target.Template]
	if !ok {
		return nil, "", errAWSUnknownTemplate
	}
	s := c.active[identity.ID()]
	if s != nil && !c.pruneSessionLocked(s, now) {
		s = nil
	}
	ip, ipErr := template.ValidateAgentSourceIP(sourceIP)
	if ipErr == nil && s != nil {
		var best *grantState
		for _, g := range s.grantIndex[pairIndexKey(pair)] {
			if g.isStanding() || g.awsLease == nil || g.awsLease.Target != target || g.awsSourceIP() != ip {
				continue
			}
			if preferredGrant(g, best) {
				best = g
			}
		}
		if best != nil {
			c.holdForOperationLocked(ctx, best)
			return best, ip, nil
		}
	}
	st, standing := c.cfg.StandingAccess(standingTerms(identity.principal(), pair))
	if !standing {
		// Unless a grant for the target needs it, the refusal is the
		// missing grant: no source IP is asked for first.
		if ipErr != nil && (!errors.Is(ipErr, aws.ErrSourceIPRequired) || s != nil && slices.ContainsFunc(s.grantIndex[pairIndexKey(pair)], func(g *grantState) bool {
			return !g.isStanding() && g.awsLease != nil && g.awsLease.Target == target
		})) {
			return nil, "", awsSourceIPError(ipErr)
		}
		if ipErr == nil && s != nil {
			if g, err := c.tryAutoDecideImplicitLocked(ctx, s, pair, repoBinding{}, ip, "", now); err != nil {
				return nil, "", err
			} else if g != nil {
				c.holdForOperationLocked(ctx, g)
				return g, ip, nil
			}
		}
		return nil, ip, ErrAccessDenied
	}
	ip, err := c.standingAWSSourceIPLocked(identity, template, sourceIP, peer)
	if err != nil {
		return nil, "", err
	}
	if s == nil {
		if s, err = c.startSlotLocked(identity, now, slotForGrant); err != nil {
			return nil, "", err
		}
	}
	g, err := c.addStandingLocked(s, st, repoBinding{}, "", ip, now)
	if err != nil {
		return nil, "", err
	}
	c.holdForOperationLocked(ctx, g)
	return g, ip, nil
}

func awsSourceIPError(err error) error {
	switch {
	case errors.Is(err, aws.ErrSourceIPUnexpected):
		return errAWSUnexpectedSourceIP
	case errors.Is(err, aws.ErrSourceIPRequired):
		return errAWSSourceIPRequired
	default:
		return errAWSInvalidSourceIP
	}
}

// awsIdentityIP is an identity's source IP for standing AWS access. It never
// expires: gw replaces it by reporting a different address, and it is removed
// when the identity ends.
type awsIdentityIP struct {
	principal agentpki.SealedPrincipal
	peer      enroll.Peer
	ip        string
}

// standingAWSSourceIPLocked returns the source IP that standing AWS
// credentials from template are bound to for identity, resolved afresh on
// every use. A template that does not take the agent's source IP needs none.
// Otherwise the address must be one the template allows; records bound to
// another address are revoked.
func (c *memoryCore) standingAWSSourceIPLocked(identity Identity, template aws.Template, reported string, peer netip.Addr) (string, error) {
	if !template.EffectiveSourceIPFromAgent() {
		if reported != "" {
			return "", errAWSUnexpectedSourceIP
		}
		return "", nil
	}
	ip, err := c.currentAWSSourceIPLocked(identity, reported, peer)
	if err != nil {
		return "", err
	}
	if ip, err = template.ValidateAgentSourceIP(ip); err != nil {
		return "", errAWSInvalidSourceIP
	}
	c.adoptAWSSourceIPLocked(identity, ip)
	return ip, nil
}

// currentAWSSourceIPLocked returns identity's current source IP for standing
// AWS access: the mTLS peer when aws.source_ip is peer; else the one gw
// reports; else the stored one. With none, gw is asked for it
// (errAWSSourceIPRequired). The address is not yet checked against any
// template.
func (c *memoryCore) currentAWSSourceIPLocked(identity Identity, reported string, peer netip.Addr) (string, error) {
	raw := reported
	if c.cfg.AWS.SourceIP == aws.SourceIPPeer {
		if !peer.IsValid() {
			return "", errAWSInvalidSourceIP
		}
		raw = peer.Unmap().String()
	} else if raw == "" {
		stored, ok := c.awsSourceIPs[identity.ID()]
		if !ok {
			return "", errAWSSourceIPRequired
		}
		raw = stored.ip
	}
	addr, err := aws.ParseAgentSourceIP(raw)
	if err != nil {
		return "", errAWSInvalidSourceIP
	}
	return addr.String(), nil
}

// adoptAWSSourceIPLocked makes ip, already checked against the template in
// use, identity's source IP: it replaces the stored address when gw reported
// it, and revokes standing records bound to any other address, which are no
// longer used.
func (c *memoryCore) adoptAWSSourceIPLocked(identity Identity, ip string) {
	id := identity.ID()
	if c.cfg.AWS.SourceIP != aws.SourceIPPeer {
		if stored, ok := c.awsSourceIPs[id]; !ok || stored.ip != ip {
			if c.awsSourceIPs == nil {
				c.awsSourceIPs = make(map[string]awsIdentityIP)
			}
			c.awsSourceIPs[id] = awsIdentityIP{principal: identity.principal(), peer: identity.peer, ip: ip}
		}
	}
	if s := c.active[id]; s != nil {
		for _, gid := range slices.Clone(s.grantOrder) {
			if g := s.grants[gid]; g != nil && isBoundStandingAWS(g) && g.awsSourceIP() != ip {
				c.revokeGrantLocked(g)
			}
		}
	}
}

// standingAWSTargetLocked returns the one AWS target that approval-free
// rules name exactly, or the zero target when they name none or several.
func (c *memoryCore) standingAWSTargetLocked(client string) aws.Target {
	var found aws.Target
	for _, rule := range c.cfg.StandingAWSTargets(client) {
		target, err := aws.ParseTarget(rule)
		if err != nil {
			continue
		}
		if found != (aws.Target{}) && found != target {
			return aws.Target{}
		}
		found = target
	}
	return found
}
