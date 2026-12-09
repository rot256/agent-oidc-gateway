package gwclient

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/bearer"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
)

const fixedBearerRoute = "/gw/v1/bearers"

type fixedBearer struct {
	ID        string        `json:"id"`
	Token     secret.String `json:"token"`
	ExpiresAt time.Time     `json:"expires_at"`
}

func (s *GatewaySession) issueFixedBearer(ctx context.Context, audience, prefix string, missingGrant error) (fixedBearer, error) {
	var result fixedBearer
	input := struct {
		Audience string `json:"audience"`
	}{Audience: audience}
	if err := doJSONPost(ctx, s.HTTPClient, s.Endpoint.Origin.Canonical+fixedBearerRoute, "", input, &result); err != nil {
		var remote *RemoteAPIError
		if errors.As(err, &remote) {
			switch {
			case remote.Status == http.StatusForbidden && remote.Code == "grant_missing":
				return fixedBearer{}, missingGrant
			case remote.Status == http.StatusTooManyRequests && remote.Code == "bearer_limit":
				if remote.RetryAfter > 0 {
					return fixedBearer{}, safeError(fmt.Sprintf("live bearer limit reached; retry in %s", time.Duration(remote.RetryAfter)*time.Second))
				}
				return fixedBearer{}, safeError("live bearer limit reached; wait for a bearer to expire")
			}
		}
		s.deleteFixedBearer(ctx, result.ID)
		return fixedBearer{}, err
	}
	if !validFixedBearerID(result.ID) || !validFixedBearerToken(result.Token.Reveal(), prefix) || !s.now().Before(result.ExpiresAt) {
		s.deleteFixedBearer(ctx, result.ID)
		return fixedBearer{}, safeError("gateway returned an invalid or expired bearer")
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

func (s *GatewaySession) deleteFixedBearer(ctx context.Context, id string) {
	if !validFixedBearerID(id) {
		return
	}
	// The caller may have canceled the launch. Allow a brief cleanup even then.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()
	s.deleteFixedBearerBeforeDeadline(ctx, id)
}

func (s *GatewaySession) deleteFixedBearerBeforeDeadline(ctx context.Context, id string) {
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, s.Endpoint.Origin.Canonical+fixedBearerRoute+"/"+id, nil)
	if err == nil {
		if resp, err := doGatewayRequest(s.HTTPClient, req); err == nil {
			_ = resp.Body.Close()
		}
	}
}

func (s *GatewaySession) getFixedBearer(ctx context.Context, id string, req fixedBearerRequest) (fixedBearer, bool, error) {
	out := fixedBearer{ID: id}
	query := url.Values{"audience": {req.audience}, "include": {"value"}}
	endpoint := s.Endpoint.Origin.Canonical + fixedBearerRoute + "/" + id + "?" + query.Encode()
	if err := doJSONRequest(ctx, s.HTTPClient, http.MethodGet, endpoint, "", nil, maxControlResponseBytes, &out); err != nil {
		var remote *RemoteAPIError
		if errors.As(err, &remote) {
			switch {
			case remote.Status == http.StatusNotFound && remote.Code == "bearer_not_found":
				return fixedBearer{}, false, nil
			case remote.Status == http.StatusBadRequest && remote.Code == "invalid_query":
				return fixedBearer{}, false, safeError("upgrade the gateway before using cached bearers with this gw client")
			}
		}
		return fixedBearer{}, false, fmt.Errorf("check cached bearer: %w", err)
	}
	if out.ID != id || !validFixedBearerToken(out.Token.Reveal(), req.prefix) || out.ExpiresAt.IsZero() {
		return fixedBearer{}, false, safeError("gateway returned an invalid cached bearer")
	}
	return out, true, nil
}
