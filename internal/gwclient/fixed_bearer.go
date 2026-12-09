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
	"github.com/rot256/agent-oidc-gateway/internal/secret"
)

const fixedBearerRoute = "/gw/v1/bearers"

type fixedBearerRequest struct {
	audience     string
	prefix       string
	missingGrant error
}

type fixedBearer struct {
	ID        string        `json:"id"`
	Token     secret.String `json:"token"`
	ExpiresAt time.Time     `json:"expires_at"`
}

// mintedBearers tracks per-run fixed bearers so they can be deleted once the
// child exits or if launch fails before handoff.
type mintedBearers struct {
	session *GatewaySession
	ids     []string
}

func (m *mintedBearers) issue(ctx context.Context, req fixedBearerRequest) (fixedBearer, error) {
	b, err := m.session.issueFixedBearer(ctx, req.audience, req.prefix, req.missingGrant)
	if err != nil {
		return fixedBearer{}, err
	}
	m.ids = append(m.ids, b.ID)
	return b, nil
}

func (m *mintedBearers) release(ctx context.Context) {
	if m == nil || m.session == nil || len(m.ids) == 0 {
		return
	}
	deleteCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()
	for _, id := range m.ids {
		m.session.deleteFixedBearerBeforeDeadline(deleteCtx, id)
	}
	m.ids = nil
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
