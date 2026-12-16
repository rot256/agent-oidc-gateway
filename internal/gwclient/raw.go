package gwclient

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/errcode"
	"github.com/rot256/agent-oidc-gateway/internal/strictjson"
	"github.com/rot256/agent-oidc-gateway/internal/tlsutil"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
)

const (
	rawRedeemRoute      = "/gw/v1/raw/redeem"
	maxRawItems         = 128
	maxRawRequestBytes  = 16 << 10
	maxRawResponseBytes = 1 << 20
)

var (
	ErrRawGrant      = errors.New("raw grant is missing or exhausted")
	ErrStoredMissing = errors.New("no stored secret matches this reference")
	ErrStoredGrant   = errors.New("no live token:redeem grant covers this stored secret")
	errRawReply      = errors.New("could not confirm raw redemption. Check remaining redemptions with \"bx status\" before trying again")
	errStoredReply   = errors.New("could not redeem stored secret")
)

type rawReference struct {
	runReference
	item rawRedeemItem
}

type rawRedeemItem struct {
	Secret        string `json:"secret,omitempty"`
	Grant         string `json:"grant,omitempty"`
	Stored        string `json:"stored,omitempty"`
	MaxValueBytes int    `json:"max_value_bytes"`
}

type rawRedeemRequest struct {
	Items               []rawRedeemItem `json:"items"`
	AllowMissing        bool            `json:"allow_missing,omitzero"`
	AvailableValueBytes int             `json:"available_value_bytes"`
	payload             []byte
}

func parseRawSelector(selector string) (rawRedeemItem, error) {
	name, grant, pinned := strings.Cut(selector, "#")
	target, err := secretpolicy.ParseRawTarget(name, nil)
	if err != nil {
		return rawRedeemItem{}, err
	}
	if pinned {
		id, ok := strings.CutPrefix(grant, "gr_")
		if !ok || !validFixedBearerID(id) {
			return rawRedeemItem{}, errors.New("expected a full raw grant ID")
		}
	}
	return rawRedeemItem{Secret: target.Secret, Grant: grant}, nil
}

func parseStoredSelector(selector string) (rawRedeemItem, error) {
	if err := secretpolicy.ValidateStoredID(selector); err != nil {
		return rawRedeemItem{}, err
	}
	return rawRedeemItem{Stored: selector}, nil
}

func hasRawGrantRef(refs []rawReference) bool {
	for _, ref := range refs {
		if ref.item.Secret != "" {
			return true
		}
	}
	return false
}

func preflightRawRequest(refs []rawReference, getenv GetenvFunc) (rawRedeemRequest, error) {
	if len(refs) == 0 {
		return rawRedeemRequest{}, nil
	}
	in := rawRedeemRequest{Items: make([]rawRedeemItem, 0, len(refs))}
	switch getenv(EnvAllowMissing) {
	case "", "0":
	case "1":
		in.AllowMissing = true
	default:
		return rawRedeemRequest{}, safeSentinel(ErrRunUsage, fmt.Sprintf(": %s must be 0 or 1", EnvAllowMissing))
	}
	_, maxStr := platformExecLimits()
	for _, ref := range refs {
		limit := maxStr - len(ref.name) - len("=\x00")
		if limit <= 0 {
			return rawRedeemRequest{}, safeSentinel(ErrRunUsage, fmt.Sprintf(": no room for a raw value in %q", ref.name))
		}
		item := ref.item
		item.MaxValueBytes = min(limit, secretpolicy.MaxRawValueBytes)
		in.Items = append(in.Items, item)
	}
	// Zero gives a lower bound before the provider wiring is known.
	err := in.encode()
	return in, err
}

// Reserve the names, equals signs, NULs, and pointers for every raw variable.
// Baxter checks the remaining space before spending any grant.
func planRawEnvironment(path string, argv, env []string, refs []rawReference, in *rawRedeemRequest) error {
	if len(refs) == 0 {
		return checkExecSize(path, argv, env)
	}
	positions := environmentPositions(env)
	for i := range refs {
		ref := &refs[i]
		if err := ref.bind(env, positions); err != nil {
			return err
		}
		env[ref.envIndex] = ref.name + "="
	}
	available, err := remainingExecBytes(path, argv, env)
	if err != nil {
		return err
	}
	in.AvailableValueBytes = available
	return in.encode()
}

func (in *rawRedeemRequest) encode() error {
	payload, err := strictjson.Marshal(in)
	if err != nil {
		return errors.New("could not encode raw references")
	}
	if len(payload) > maxRawRequestBytes {
		return safeSentinel(ErrRunUsage, ": raw references exceed Baxter's batch size limit")
	}
	in.payload = payload
	return nil
}

func (s *GatewaySession) redeemRawForRun(ctx context.Context, in rawRedeemRequest, refs []rawReference) ([]*string, error) {
	// Use a fresh pinned HTTP/1.1 client. The POST has no replay body and
	// the pinned client rejects redirects.
	client, err := newSessionMTLSClient(
		s.Endpoint,
		&s.generation().ClientTLSCert,
		s.nowFn,
		tlsutil.PinnedHTTPClientOptions{
			RequestTimeout: defaultControlTimeout,
		},
	)
	if err != nil {
		return nil, errors.New("could not prepare raw redemption")
	}
	defer client.CloseIdleConnections()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.Endpoint.Origin.Canonical+rawRedeemRoute, bytes.NewReader(in.payload))
	if err != nil {
		return nil, errors.New("could not prepare raw redemption")
	}
	req.GetBody = nil
	req.Close = true
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	replyErr := errRawReply
	if !hasRawGrantRef(refs) {
		replyErr = errStoredReply
	}
	resp, err := doGatewayRequest(client, req)
	if err != nil {
		return nil, replyErr
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxRawResponseBytes+1))
	defer clear(body[:cap(body)])
	if err != nil || len(body) > maxRawResponseBytes {
		return nil, replyErr
	}
	if resp.StatusCode != http.StatusOK {
		remote := parseRemoteAPIError(resp, body)
		switch {
		case errors.Is(remote, ErrGatewayLocked):
			return nil, remote
		case remote.isMissingGrant():
			if len(remote.Pairs) == 1 {
				i := remote.Pairs[0].Index
				if i >= 0 && i < len(refs) {
					reason := ErrRawGrant
					if refs[i].item.Stored != "" {
						reason = ErrStoredGrant
					}
					return nil, newMissingGrantError(reason, fmt.Sprintf(" for %q", refs[i].name), remote.Need)
				}
			}
			return nil, newMissingGrantError(ErrRawGrant, "", remote.Need)
		case remote.Status == http.StatusNotFound && remote.Code == errcode.StoredMissing:
			if len(remote.Pairs) == 1 {
				i := remote.Pairs[0].Index
				if i >= 0 && i < len(refs) {
					return nil, safeWrap(fmt.Sprintf("%s for %q", ErrStoredMissing.Error(), refs[i].name), ErrStoredMissing)
				}
			}
			return nil, ErrStoredMissing
		case remote.Status == http.StatusRequestEntityTooLarge && remote.Code == errcode.RawSizeLimit:
			return nil, safeError("raw values exceed the environment or Baxter response size limit")
		case remote.Status == http.StatusTooManyRequests && remote.RetryAfter > 0:
			return nil, safeWrap(fmt.Sprintf("raw redemption failed: %s. Retry in %s", remote.Error(), time.Duration(remote.RetryAfter)*time.Second), remote)
		default:
			return nil, fmt.Errorf("raw redemption failed: %w", remote)
		}
	}
	values, err := decodeRawValues(in, body)
	if err != nil {
		return nil, replyErr
	}
	return values, nil
}

func decodeRawValues(in rawRedeemRequest, body []byte) ([]*string, error) {
	var out struct {
		Results []struct {
			Index *int    `json:"index"`
			Value *string `json:"value"`
			Error *struct {
				Code string `json:"code"`
			} `json:"error"`
		} `json:"results"`
	}
	if strictjson.Unmarshal(body, &out) != nil || len(out.Results) != len(in.Items) {
		return nil, errRawReply
	}
	values := make([]*string, len(in.Items))
	seen := make([]bool, len(in.Items))
	remaining := in.AvailableValueBytes
	for _, result := range out.Results {
		if result.Index == nil || *result.Index < 0 || *result.Index >= len(values) || seen[*result.Index] {
			return nil, errRawReply
		}
		i := *result.Index
		seen[i] = true
		if result.Value == nil {
			// A stored secret is missing when it is gone or when no
			// token:redeem grant covers it.
			if !in.AllowMissing || result.Error == nil {
				return nil, errRawReply
			}
			code, _ := errcode.Parse(result.Error.Code)
			if code != errcode.GrantMissing && (in.Items[i].Stored == "" || code != errcode.StoredMissing) {
				return nil, errRawReply
			}
			continue
		}
		value := *result.Value
		if result.Error != nil || strings.ContainsRune(value, 0) || len(value) > in.Items[i].MaxValueBytes || len(value) > remaining {
			return nil, errRawReply
		}
		values[i] = result.Value
		remaining -= len(value)
	}
	return values, nil
}

func applyRawValues(env []string, refs []rawReference, values []*string) []string {
	missing := false
	for i, value := range values {
		ref := refs[i]
		if value == nil {
			env[ref.envIndex] = ""
			missing = true
			continue
		}
		env[ref.envIndex] = ref.name + "=" + *value
	}
	if missing {
		env = slices.DeleteFunc(env, func(s string) bool { return s == "" })
	}
	return env
}
