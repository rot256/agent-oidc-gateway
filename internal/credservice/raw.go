package credservice

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/rot256/agent-oidc-gateway/internal/errcode"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/gwcompat"
	"github.com/rot256/agent-oidc-gateway/internal/strictjson"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
)

const (
	routeRawRedeem      = "/gw/v1/raw/redeem"
	maxRawRequestBytes  = 16 << 10
	maxRawResponseBytes = 1 << 20
)

type rawRedeemItem struct {
	Secret        string  `json:"secret,omitzero"`
	Grant         *string `json:"grant,omitzero"`
	Stored        string  `json:"stored,omitzero"`
	MaxValueBytes *int32  `json:"max_value_bytes"`
}

type rawRedeemInput struct {
	Items               []rawRedeemItem `json:"items"`
	AllowMissing        bool            `json:"allow_missing,omitzero"`
	AvailableValueBytes *int32          `json:"available_value_bytes"`
}

type rawRedeemResult struct {
	Index int         `json:"index"`
	Value *string     `json:"value,omitzero"`
	Error *apiProblem `json:"error,omitzero"`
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
		return writeControlError(w, http.StatusBadRequest, errcode.InvalidRequest, "Submit 1 to 128 items and a nonnegative available_value_bytes limit.", nil)
	}
	pairs := make([]grants.Pair, len(in.Items))
	for i, item := range in.Items {
		hasSecret := item.Secret != ""
		hasStored := item.Stored != ""
		if hasSecret == hasStored || item.MaxValueBytes == nil || *item.MaxValueBytes <= 0 {
			return writeControlError(w, http.StatusBadRequest, errcode.InvalidRequest, "Use an exact secret name or tokenized reference and a positive max_value_bytes limit.", []PairIssue{{
				Index: i, Code: errcode.InvalidRawSelector, Message: "Check this raw selector and its byte limit.",
			}})
		}
		if hasStored {
			if item.Grant != nil || secretpolicy.ValidateStoredID(item.Stored) != nil {
				return writeControlError(w, http.StatusBadRequest, errcode.InvalidRequest, "Use an exact stored secret id without a grant ID and a positive max_value_bytes limit.", []PairIssue{{
					Index: i, Code: errcode.InvalidRawSelector, Message: "Check this raw selector and its byte limit.",
				}})
			}
			pairs[i] = secretpolicy.StoredPair(secretpolicy.PermTokenRedeem, item.Stored)
			continue
		}
		pair, err := grants.ParsePair(secretpolicy.PermTokenRaw, item.Secret, nil)
		validID := true
		if item.Grant != nil {
			raw, found := strings.CutPrefix(*item.Grant, "gr_")
			validID = found && validHandle(raw)
		}
		if err != nil || !validID {
			return writeControlError(w, http.StatusBadRequest, errcode.InvalidRequest, "Use an exact secret name, an optional full grant ID, and a positive max_value_bytes limit.", []PairIssue{{
				Index: i, Code: errcode.InvalidRawSelector, Message: "Check this raw selector and its byte limit.",
			}})
		}
		pairs[i] = pair
	}

	body, problem, status, err := c.redeemRaw(r.Context(), identity, in, pairs)
	defer clear(body[:cap(body)])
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
	defer c.unlock()

	now := c.now().UTC()
	if err := c.checkIdentityLocked(identity, now); err != nil {
		return nil, apiProblem{}, 0, err
	}
	s := c.active[identity.ID()]
	if s != nil && !c.pruneSessionLocked(s, now) {
		s = nil
	}

	results := make([]rawRedeemResult, len(in.Items))
	storedValues := make([][]byte, len(in.Items))
	chosen := make(map[*grantState]struct{})
	// Each stored secret redeemed, under the token:redeem grant chosen.
	storedChosen := make(map[*grantState]*storedSecret)
	for i, item := range in.Items {
		result := &results[i]
		result.Index = i
		if item.Stored != "" {
			sec := c.stored[item.Stored]
			g := c.storedGrantLocked(s, secretpolicy.PermTokenRedeem, item.Stored, now)
			if sec != nil && g == nil && s != nil {
				if err := gwcompat.Check(ctx); err != nil {
					return nil, apiProblem{}, 0, err
				}
				var err error
				g, err = c.tryAutoDecideImplicitLocked(ctx, s, pairs[i], repoBinding{}, "", "", now)
				if err != nil {
					return nil, apiProblem{}, 0, err
				}
				now = c.now().UTC()
				sec = c.stored[item.Stored]
				if g != nil && !c.isGrantLiveLocked(g, now) {
					g = nil
				}
			}
			if sec != nil && g != nil {
				c.holdForOperationLocked(ctx, g)
				storedChosen[g] = sec
				storedValues[i] = sec.value
				continue
			}
			missing, status := storedMissing(), http.StatusNotFound
			if sec != nil {
				// Only a grant on the reference lets anyone redeem it,
				// the agent that stored it included.
				missing = apiProblem{
					Code: errcode.GrantMissing, Message: "Redeeming this stored secret needs a token:redeem grant on it.",
					Need: []GrantNeed{c.needLocked(identity.principal(), pairs[i])},
				}
				status = http.StatusForbidden
			}
			if !in.AllowMissing {
				missing.Pairs = []PairIssue{{Index: i, Code: missing.Code, Message: missing.Message}}
				return nil, missing, status, nil
			}
			result.Error = &missing
			continue
		}
		pair := pairs[i]
		raw := c.cfg.Secrets[pair.Target.Secret].Raw
		var g *grantState
		if s != nil && raw {
			g = c.rawGrantLocked(s, pair, item.Grant, now)
		}
		if g == nil && raw && item.Grant == nil {
			// An approval-free raw rule without a redemption budget is
			// standing access.
			if st, ok := c.cfg.StandingAccess(standingTerms(identity.principal(), pair)); ok {
				var err error
				if s == nil {
					if s, err = c.startSlotLocked(identity, now, slotForGrant); err != nil {
						return nil, apiProblem{}, 0, err
					}
				}
				if g, err = c.addStandingLocked(s, st, repoBinding{}, "", "", now); err != nil {
					return nil, apiProblem{}, 0, err
				}
			} else if s != nil {
				if err := gwcompat.Check(ctx); err != nil {
					return nil, apiProblem{}, 0, err
				}
				var err error
				g, err = c.tryAutoDecideImplicitLocked(ctx, s, pair, repoBinding{}, "", "", now)
				if err != nil {
					return nil, apiProblem{}, 0, err
				}
				if g != nil {
					now = c.now().UTC()
				}
			}
		}
		if g != nil {
			c.holdForOperationLocked(ctx, g)
			chosen[g] = struct{}{}
			continue
		}
		missing := apiProblem{
			Code: errcode.GrantMissing, Message: "No live raw grant matches this selector.",
			Need: []GrantNeed{c.needLocked(identity.principal(), pair)},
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
	// Re-verify chosen grants and stored secrets before reading any stored
	// secret value bytes, since an implicit decider call on a later item may
	// have released c.mu while a secret was deleted or a grant revoked.
	now = c.now().UTC()
	if err := c.checkIdentityLocked(identity, now); err != nil {
		return nil, apiProblem{}, 0, err
	}
	if (len(chosen) > 0 || len(storedChosen) > 0) && !now.Before(s.deadline) {
		return nil, apiProblem{}, 0, errOperationFenced
	}
	for g := range chosen {
		if !c.isGrantLiveLocked(g, now) {
			return nil, apiProblem{}, 0, errOperationFenced
		}
	}
	for g, sec := range storedChosen {
		if !c.isGrantLiveLocked(g, now) || c.stored[sec.id] != sec {
			return nil, apiProblem{}, 0, errOperationFenced
		}
	}

	var encoded wipeBuffer
	committed := false
	defer func() {
		if !committed {
			encoded.clear()
		}
	}()
	encoded.writeString(`{"results":[`)
	var sum int
	for i, result := range results {
		item := in.Items[i]
		var encodedItem []byte
		var err error
		if result.Error != nil {
			encodedItem, err = strictjson.Marshal(result)
			if err != nil {
				return nil, apiProblem{Code: errcode.InternalError, Message: "Baxter could not encode the raw response."}, http.StatusInternalServerError, nil
			}
		} else if item.Stored != "" {
			tok := storedValues[i]
			if len(tok) > secretpolicy.MaxStoredValueBytes || len(tok) > int(*item.MaxValueBytes) ||
				len(tok) > int(*in.AvailableValueBytes)-sum {
				return rawSizeFailure()
			}
			if !utf8.Valid(tok) || bytes.IndexByte(tok, 0) >= 0 {
				return nil, apiProblem{Code: errcode.InvalidRawValue, Message: "A stored secret cannot be delivered as an environment value."}, http.StatusInternalServerError, nil
			}
			sum += len(tok)
			encodedItem, err = encodeStoredRedeemItem(i, tok)
			if err != nil {
				clear(encodedItem[:cap(encodedItem)])
				return nil, apiProblem{Code: errcode.InternalError, Message: "Baxter could not encode the raw response."}, http.StatusInternalServerError, nil
			}
		} else {
			value := c.cfg.Secrets[pairs[i].Target.Secret].Value.Reveal()
			if len(value) > secretpolicy.MaxRawValueBytes || len(value) > int(*item.MaxValueBytes) ||
				len(value) > int(*in.AvailableValueBytes)-sum {
				return rawSizeFailure()
			}
			if !utf8.ValidString(value) || strings.ContainsRune(value, 0) {
				return nil, apiProblem{Code: errcode.InvalidRawValue, Message: "A raw secret cannot be delivered as an environment value."}, http.StatusInternalServerError, nil
			}
			sum += len(value) // Every item consumes environment space, including aliases.
			result.Value = &value
			encodedItem, err = strictjson.Marshal(result)
			if err != nil {
				return nil, apiProblem{Code: errcode.InternalError, Message: "Baxter could not encode the raw response."}, http.StatusInternalServerError, nil
			}
		}

		if i > 0 {
			encoded.writeByte(',')
		}
		if encoded.len()+len(encodedItem)+len("]}") > maxRawResponseBytes {
			clear(encodedItem[:cap(encodedItem)])
			return rawSizeFailure()
		}
		encoded.write(encodedItem)
		clear(encodedItem[:cap(encodedItem)])
	}
	encoded.writeString("]}")

	if err := ctx.Err(); err != nil {
		return nil, apiProblem{}, 0, err
	}
	now = c.now().UTC()
	if err := c.checkIdentityLocked(identity, now); err != nil {
		return nil, apiProblem{}, 0, err
	}
	if (len(chosen) > 0 || len(storedChosen) > 0) && !now.Before(s.deadline) {
		return nil, apiProblem{}, 0, errOperationFenced
	}
	for g := range chosen {
		if !c.isGrantLiveLocked(g, now) {
			return nil, apiProblem{}, 0, errOperationFenced
		}
	}
	for g, sec := range storedChosen {
		if !c.isGrantLiveLocked(g, now) || c.stored[sec.id] != sec {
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
		c.queueInfoLocked("raw_redeemed", "principal_id", identity.ID(), "grant", g.id, "client", identity.principal().Client())
	}
	for g, sec := range storedChosen {
		// A redemption is a use: it restarts the grant's idle timeout.
		g.use(s, now)
		sec.lastUsedAt = now
		c.queueInfoLocked("stored_secret_redeemed", "principal_id", identity.ID(), "grant", g.id, "ref", sec.id, "owner", sec.creatorID, "client", identity.principal().Client())
	}
	if len(chosen) > 0 || len(storedChosen) > 0 {
		c.pruneSessionLocked(s, now)
	}
	for _, pair := range pairs {
		if pair.Target.Kind == grants.TargetRawSecret {
			c.usage.record("secret:"+pair.Target.Secret, now)
		}
	}
	committed = true
	return encoded.buf, apiProblem{}, http.StatusOK, nil
}

// wipeBuffer clears replaced backing arrays whenever growth reallocates so
// transient plaintext copies are not left on the heap.
type wipeBuffer struct {
	buf []byte
}

func (w *wipeBuffer) grow(n int) {
	need := len(w.buf) + n
	if need <= cap(w.buf) {
		return
	}
	nextCap := max(2*cap(w.buf), need)
	next := make([]byte, len(w.buf), nextCap)
	copy(next, w.buf)
	clear(w.buf[:cap(w.buf)])
	w.buf = next
}

func (w *wipeBuffer) write(p []byte) {
	w.grow(len(p))
	w.buf = append(w.buf, p...)
}

func (w *wipeBuffer) writeString(s string) {
	w.grow(len(s))
	w.buf = append(w.buf, s...)
}

func (w *wipeBuffer) writeByte(b byte) {
	w.grow(1)
	w.buf = append(w.buf, b)
}

func (w *wipeBuffer) len() int { return len(w.buf) }

func (w *wipeBuffer) clear() {
	clear(w.buf[:cap(w.buf)])
	w.buf = nil
}

func encodeStoredRedeemItem(index int, value []byte) ([]byte, error) {
	// Reserve worst-case JSON escaping (\uXXXX = 6 bytes per byte) plus
	// framing so AppendQuote never reallocates and abandons plaintext bytes.
	buf := make([]byte, 0, len(value)*6+48)
	buf = append(buf, `{"index":`...)
	buf = strconv.AppendInt(buf, int64(index), 10)
	buf = append(buf, `,"value":`...)
	var err error
	buf, err = jsontext.AppendQuote(buf, value)
	if err != nil {
		return buf, err
	}
	buf = append(buf, '}')
	return buf, nil
}

func rawSizeFailure() ([]byte, apiProblem, int, error) {
	return nil, apiProblem{
		Code: errcode.RawSizeLimit, Message: "The raw values exceed a per-item, combined, or response byte limit.",
	}, http.StatusRequestEntityTooLarge, nil
}

func (c *memoryCore) rawGrantLocked(s *sessionState, pair grants.Pair, pin *string, now time.Time) *grantState {
	var best *grantState
	for _, g := range s.grantIndex[pairIndexKey(pair)] {
		if (pin != nil && g.id != *pin) || !c.isGrantLiveLocked(g, now) || !g.coversRawBudget(1) {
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
