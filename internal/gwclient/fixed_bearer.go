package gwclient

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/bearer"
	"github.com/rot256/agent-oidc-gateway/internal/errcode"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
)

const fixedBearerRoute = "/gw/v1/bearers"

type fixedBearerRequest struct {
	audience string
	prefix   string
	// missingGrant returns the error for a missing grant, given the
	// missing pairs Bxtion named with its policy advice (if any).
	missingGrant func(needs []GrantNeed) error
}

type fixedBearer struct {
	ID        string        `json:"id"`
	Token     secret.String `json:"token"`
	ExpiresAt time.Time     `json:"expires_at"`
}

// acquireFixedBearer asks Bxtion for an existing reusable bearer for the
// requested audience and caller peer, or mints a new one if none exists.
// Bearers are owned by Bxtion and expire on their own; callers do not
// delete them when a wrapped process finishes.
func (s *GatewaySession) acquireFixedBearer(ctx context.Context, req fixedBearerRequest) (fixedBearer, error) {
	var result fixedBearer
	input := struct {
		Audience string `json:"audience"`
		Reuse    bool   `json:"reuse"`
	}{Audience: req.audience, Reuse: true}
	if err := doJSONPost(ctx, s.HTTPClient, s.Endpoint.Origin.Canonical+fixedBearerRoute, "", input, &result); err != nil {
		var remote *RemoteAPIError
		if errors.As(err, &remote) {
			switch {
			case remote.Status == http.StatusForbidden && remote.Code == errcode.GrantMissing.String():
				return fixedBearer{}, req.missingGrant(remote.Need)
			case remote.Status == http.StatusTooManyRequests && remote.Code == errcode.BearerLimit.String():
				if remote.RetryAfter > 0 {
					return fixedBearer{}, safeError(fmt.Sprintf("live bearer limit reached; retry in %s", time.Duration(remote.RetryAfter)*time.Second))
				}
				return fixedBearer{}, safeError("live bearer limit reached; wait for a bearer to expire")
			}
		}
		return fixedBearer{}, err
	}
	if !validFixedBearerID(result.ID) || !validFixedBearerToken(result.Token.Reveal(), req.prefix) || !s.now().Before(result.ExpiresAt) {
		return fixedBearer{}, safeError("Bxtion returned an invalid or expired bearer")
	}
	return result, nil
}

func validFixedBearerID(id string) bool {
	return len(id) == 64 && strings.Trim(id, "0123456789abcdef") == ""
}

func validFixedBearerToken(token, prefix string) bool {
	length := bearer.ForwardLength
	if prefix == bearer.HetznerPrefix {
		length = bearer.HetznerLength
	}
	suffix, ok := strings.CutPrefix(token, prefix)
	if !ok || len(token) != length {
		return false
	}
	var raw [45]byte
	n, err := base64.RawURLEncoding.Strict().Decode(raw[:], []byte(suffix))
	return err == nil && n == base64.RawURLEncoding.DecodedLen(length-len(prefix))
}
