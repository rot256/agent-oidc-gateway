package credservice

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/aws"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
)

const routeAWSCredentials = "/gw/v1/aws/credentials"

var (
	errAWSUnknownTemplate    = errors.New("unknown AWS template")
	errAWSInvalidSourceIP    = errors.New("invalid AWS source IP")
	errAWSUnexpectedSourceIP = errors.New("unexpected AWS source IP")
)

type awsCredentialsInput struct {
	Target   string `json:"target"`
	SourceIP string `json:"source_ip"`
}

type grantNeed struct {
	Permission string `json:"permission"`
	Target     string `json:"target"`
	SourceIP   string `json:"source_ip,omitempty"`
}

func (c *memoryCore) serveAWSCredentials(w http.ResponseWriter, r *http.Request, identity Identity) int {
	var in awsCredentialsInput
	if status := readControlJSON(w, r, &in); status != 0 {
		return status
	}
	pair, err := grants.ParsePair(aws.Permission, in.Target, nil)
	if err != nil {
		return writeControlError(w, http.StatusBadRequest, "invalid_target", "Use an AWS template or a template with an exact resource ARN.", nil)
	}
	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()
	c.mu.Lock()
	g, ip, err := c.awsGrantLocked(identity, pair, in.SourceIP)
	vendor := c.awsVendor
	c.mu.Unlock()
	if err != nil {
		return writeAWSError(w, pair.Target.String(), ip, err)
	}

	// Pin the exact grant through the wait for the lease and the STS calls.
	defer context.AfterFunc(g.ctx, cancel)()
	w.Header().Set("Content-Type", "application/json")
	var body []byte
	audit, err := vendor.Vend(ctx, g.awsLease, g.id, func(result *aws.Credentials, policyEnd time.Time) (time.Time, error) {
		var prepared []byte
		if result != nil {
			// Prepare the response before the final clock and authority check.
			var err error
			prepared, err = json.Marshal(result)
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
		if s == nil || !now.Before(s.deadline) || now.Before(s.minLeafStart) ||
			s.grants[g.id] != g || !c.isGrantLiveLocked(g, now) || !c.approvalStillAllowed(c.cfg, g.approval()) {
			return time.Time{}, errOperationFenced
		}
		if err := ctx.Err(); err != nil {
			return time.Time{}, err
		}
		grantEnd := g.expiry()
		if g.refreshable && !grantEnd.IsZero() {
			// Compute the deadline this use would authorize without extending
			// the grant until a fresh credential is committed to delivery.
			if next := now.Add(g.accessDuration); next.After(grantEnd) {
				grantEnd = next
			}
		}
		deadline := earliestDeadline(grantEnd, earliestDeadline(identity.principal().NotAfter(), s.deadline))
		if result != nil {
			if policyEnd.After(deadline) || !now.Before(result.Expiration) {
				return time.Time{}, errOperationFenced
			}
			g.use(s, now)
			body = prepared
		}
		return deadline, nil
	})
	if audit != nil {
		defer audit()
	}
	if err != nil {
		return writeAWSError(w, pair.Target.String(), ip, err)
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

func writeAWSError(w http.ResponseWriter, target, ip string, err error) int {
	var unavailable *aws.Unavailable
	switch {
	case errors.Is(err, errAWSUnknownTemplate):
		return writeControlError(w, http.StatusBadRequest, "invalid_target", "Unknown AWS template. Check capabilities for configured templates.", nil)
	case errors.Is(err, errAWSUnexpectedSourceIP):
		return writeControlError(w, http.StatusBadRequest, "invalid_source_ip", "Omit source_ip for this AWS template.", nil)
	case errors.Is(err, errAWSInvalidSourceIP):
		return writeControlError(w, http.StatusBadRequest, "invalid_source_ip", "This source_ip does not match the AWS template's requirements. Check capabilities for source_ip_from_agent and source_ips.", nil)
	case errors.Is(err, ErrAccessDenied):
		return writeControlProblem(w, http.StatusForbidden, apiProblem{
			Code: "grant_missing", Message: "Request this exact AWS grant before fetching credentials.",
			Need: []grantNeed{{Permission: aws.Permission, Target: target, SourceIP: ip}},
		})
	case errors.As(err, &unavailable):
		if unavailable.RetryAfter > 0 {
			w.Header().Set("Retry-After", strconv.Itoa(unavailable.RetryAfter))
		}
		return writeControlError(w, http.StatusBadGateway, "upstream_unavailable", "AWS did not issue credentials. Try again later.", nil)
	case errors.Is(err, aws.ErrGrantExpiring):
		return writeControlError(w, http.StatusConflict, "grant_expiring", "Not enough time remains to issue AWS credentials. Request a longer grant or check your certificate and enrollment expiry.", nil)
	default:
		return writeOperationError(w, err)
	}
}

func (c *memoryCore) awsGrantLocked(identity Identity, pair grants.Pair, sourceIP string) (*grantState, string, error) {
	now := c.now().UTC()
	if err := c.checkIdentityLocked(identity, now); err != nil {
		return nil, "", err
	}
	target := pair.Target.AWS
	template, ok := c.cfg.AWS.Templates[target.Template]
	if !ok {
		return nil, "", errAWSUnknownTemplate
	}
	if !template.SourceIPFromAgent && sourceIP != "" {
		return nil, "", errAWSUnexpectedSourceIP
	}
	ip, err := template.ValidateAgentSourceIP(sourceIP)
	if err != nil {
		return nil, "", errAWSInvalidSourceIP
	}
	var best *grantState
	if s := c.active[identity.ID()]; s != nil && c.pruneSessionLocked(s, now) {
		for _, g := range s.grantIndex[pairIndexKey(pair)] {
			if g.awsLease == nil || g.awsLease.Target != target || g.awsSourceIP() != ip ||
				!c.approvalStillAllowed(c.cfg, g.approval()) {
				continue
			}
			if preferredGrant(g, best) {
				best = g
			}
		}
	}
	if best == nil {
		return nil, ip, ErrAccessDenied
	}
	return best, ip, nil
}
