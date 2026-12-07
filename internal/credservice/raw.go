package credservice

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/gwcompat"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
)

const (
	routeRawRedeem      = "/gw/v1/raw/redeem"
	maxRawRequestBytes  = 16 << 10
	maxRawResponseBytes = 1 << 20
)

type rawRedeemItem struct {
	Secret        string  `json:"secret"`
	Grant         *string `json:"grant,omitzero"`
	MaxValueBytes *int32  `json:"max_value_bytes"`
}

type rawRedeemInput struct {
	Items               []rawRedeemItem `json:"items"`
	AllowMissing        bool            `json:"allow_missing,omitzero"`
	AvailableValueBytes *int32          `json:"available_value_bytes"`
}

type rawRedeemResult struct {
	Index int         `json:"index"`
	Value *string     `json:"value,omitempty"`
	Error *apiProblem `json:"error,omitempty"`
}

func (g *grantState) coversRawBudget(limit int) bool {
	return g.maxRedemptions == 0 || (limit > 0 && g.rawRemaining >= limit)
}

func (g *grantState) remainingRawBudget() *int {
	if g.maxRedemptions == 0 {
		return nil
	}
	remaining := g.rawRemaining
	return &remaining
}

func (c *memoryCore) serveRawRedeem(w http.ResponseWriter, r *http.Request, identity Identity) int {
	var in rawRedeemInput
	if status := readBoundedControlJSON(w, r, &in, maxRawRequestBytes, true); status != 0 {
		return status
	}
	if len(in.Items) == 0 || len(in.Items) > maxPairsPerRequest || in.AvailableValueBytes == nil || *in.AvailableValueBytes < 0 {
		return writeControlError(w, http.StatusBadRequest, "invalid_request", "Submit 1 to 128 items and a nonnegative available_value_bytes limit.", nil)
	}
	pairs := make([]grants.Pair, 0, len(in.Items))
	for i, item := range in.Items {
		pair, err := grants.ParsePair(secretpolicy.PermTokenRaw, item.Secret, nil)
		validID := true
		if item.Grant != nil {
			raw, found := strings.CutPrefix(*item.Grant, "gr_")
			validID = found && validHandle(raw)
		}
		if err != nil || !validID || item.MaxValueBytes == nil || *item.MaxValueBytes <= 0 {
			return writeControlError(w, http.StatusBadRequest, "invalid_request", "Use an exact secret name, an optional full grant ID, and a positive max_value_bytes limit.", []PairIssue{{
				Index: i, Code: "invalid_raw_selector", Message: "Check this raw selector and its byte limit.",
			}})
		}
		pairs = append(pairs, pair)
	}

	body, problem, status, err := c.redeemRaw(r.Context(), identity, in, pairs)
	if err != nil {
		return writeOperationError(w, err)
	}
	if status != http.StatusOK {
		return writeControlProblem(w, status, problem)
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(http.StatusOK)
	if _, err := w.Write(body); err == nil {
		_ = http.NewResponseController(w).Flush()
	}
	return http.StatusOK
}

// redeemRaw resolves every selector against the same snapshot. Neither
// encoding nor a failed validation can spend a grant. Once committed, a
// failed write does not return uses or allow an implicit retry.
func (c *memoryCore) redeemRaw(ctx context.Context, identity Identity, in rawRedeemInput, pairs []grants.Pair) ([]byte, apiProblem, int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	now := c.now().UTC()
	if err := c.checkIdentityLocked(identity, now); err != nil {
		return nil, apiProblem{}, 0, err
	}
	s := c.active[identity.ID()]
	if s != nil && !c.pruneSessionLocked(s, now) {
		s = nil
	}
	results := make([]rawRedeemResult, len(pairs))
	chosen := make(map[*grantState]struct{})
	for i, pair := range pairs {
		result := &results[i]
		result.Index = i
		var g *grantState
		if s != nil && c.cfg.Secrets[pair.Target.Secret].Raw {
			g = c.rawGrantLocked(s, pair, in.Items[i].Grant, now)
		}
		if g != nil {
			chosen[g] = struct{}{}
			continue
		}
		missing := apiProblem{
			Code: "grant_missing", Message: "No live raw grant matches this selector.",
			Need: []grantNeed{{Permission: pair.Permission, Target: pair.Target.Secret}},
		}
		if !in.AllowMissing {
			missing.Pairs = []PairIssue{{Index: i, Code: missing.Code, Message: missing.Message}}
			return nil, missing, http.StatusForbidden, nil
		}
		result.Error = &missing
	}
	if err := ctx.Err(); err != nil {
		return nil, apiProblem{}, 0, err
	}
	if err := gwcompat.Check(ctx); err != nil {
		return nil, apiProblem{}, 0, err
	}

	var encoded bytes.Buffer
	encoded.WriteString(`{"results":[`)
	var sum int
	for i, result := range results {
		if result.Error == nil {
			value := c.cfg.Secrets[pairs[i].Target.Secret].Value
			if len(value) > secretpolicy.MaxRawValueBytes || len(value) > int(*in.Items[i].MaxValueBytes) ||
				len(value) > int(*in.AvailableValueBytes)-sum {
				return rawSizeFailure()
			}
			if !utf8.ValidString(value) || strings.ContainsRune(value, 0) {
				return nil, apiProblem{Code: "invalid_raw_value", Message: "A raw secret cannot be delivered as an environment value."}, http.StatusInternalServerError, nil
			}
			sum += len(value) // Every item consumes environment space, including aliases.
			result.Value = &value
		}

		item, err := json.Marshal(result)
		if err != nil {
			return nil, apiProblem{Code: "internal_error", Message: "The gateway could not encode the raw response."}, http.StatusInternalServerError, nil
		}
		if i > 0 {
			encoded.WriteByte(',')
		}
		if encoded.Len()+len(item)+len("]}") > maxRawResponseBytes {
			return rawSizeFailure()
		}
		encoded.Write(item)
	}
	encoded.WriteString("]}")

	if err := ctx.Err(); err != nil {
		return nil, apiProblem{}, 0, err
	}
	now = c.now().UTC()
	if err := c.checkIdentityLocked(identity, now); err != nil {
		return nil, apiProblem{}, 0, err
	}
	if len(chosen) > 0 && !now.Before(s.deadline) {
		return nil, apiProblem{}, 0, errOperationFenced
	}
	for g := range chosen {
		if !c.isGrantLiveLocked(g, now) {
			return nil, apiProblem{}, 0, errOperationFenced
		}
	}
	for g := range chosen {
		if g.maxRedemptions != 0 {
			g.rawRemaining--
		}
		if g.maxRedemptions != 0 && g.rawRemaining == 0 {
			c.revokeGrantLocked(g)
			s.lastUsedAt.record(now)
		} else {
			g.use(s, now)
		}
		c.log.Info("raw_redeemed", "principal_id", identity.ID(), "grant", g.id)
	}
	if len(chosen) > 0 {
		c.pruneSessionLocked(s, now)
	}
	return encoded.Bytes(), apiProblem{}, http.StatusOK, nil
}

func rawSizeFailure() ([]byte, apiProblem, int, error) {
	return nil, apiProblem{
		Code: "raw_size_limit", Message: "The raw values exceed a per-item, combined, or response byte limit.",
	}, http.StatusRequestEntityTooLarge, nil
}

func (c *memoryCore) rawGrantLocked(s *sessionState, pair grants.Pair, pin *string, now time.Time) *grantState {
	var best *grantState
	for _, g := range s.grantIndex[pairIndexKey(pair)] {
		if (pin != nil && g.id != *pin) || !c.isGrantLiveLocked(g, now) || !g.coversRawBudget(1) ||
			!c.approvalStillAllowed(c.cfg, g.approval()) {
			continue
		}
		if best == nil || rawGrantBefore(g, best, s.deadline) {
			best = g
		}
	}
	return best
}

func rawGrantBefore(a, b *grantState, deadline time.Time) bool {
	ae, be := earliestDeadline(a.expiry(), deadline), earliestDeadline(b.expiry(), deadline)
	if !ae.Equal(be) {
		return ae.Before(be)
	}
	if (a.maxRedemptions == 0) != (b.maxRedemptions == 0) {
		return a.maxRedemptions != 0
	}
	if a.rawRemaining != b.rawRemaining {
		return a.rawRemaining < b.rawRemaining
	}
	return a.id < b.id
}
