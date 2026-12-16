package github

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/errcode"
	"github.com/rot256/agent-oidc-gateway/internal/ghproxy/wire"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
)

type proxyTestAuthority struct {
	Authorizer
	grant   context.Context
	apiBase string
	authErr error
}

func (a proxyTestAuthority) IsLocked() bool { return false }

func (a proxyTestAuthority) Config() *config.Config {
	return &config.Config{GitHub: githubpolicy.GitHubConfig{
		Token: secret.New("fixture-proxy-token"), APIBaseURL: a.apiBase,
	}}
}

func (a proxyTestAuthority) Authorize(context.Context, credservice.Identity, grants.Pair) (*credservice.AuthorizationResult, error) {
	if a.authErr != nil {
		return nil, a.authErr
	}
	return &credservice.AuthorizationResult{Ctx: a.grant, Done: a.grant.Done()}, nil
}

func TestGitHubProxyRefusesNonPublicInstallation(t *testing.T) {
	upstream := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		t.Fatalf("refused proxy request reached transport: %s", r.URL)
		return nil, nil
	})
	authority := proxyTestAuthority{grant: t.Context(), apiBase: "https://api.example.invalid"}
	service := NewService(authority, auditlog.New(io.Discard, 10), WithHTTPClient(&http.Client{Transport: upstream}))
	for _, host := range []string{wire.APIHost, wire.GitHost, wire.UploadHost} {
		t.Run(host, func(t *testing.T) {
			r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, wire.Route, nil)
			r.Header.Set(wire.HostHeader, host)
			r.Header.Set(wire.MethodHeader, http.MethodGet)
			r.Header.Set(wire.TargetHeader, "/fixture")
			w := httptest.NewRecorder()
			status := service.serveProxy(w, r, credservice.Identity{})
			if status != http.StatusServiceUnavailable || w.Header().Get(wire.ErrorHeader) != errcode.GithubNotConfigured.String() {
				t.Fatalf("proxy refusal = %d, %s", status, w.Body)
			}
		})
	}
	t.Run("scoped read", func(t *testing.T) {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/repos/acme/widgets/readme", nil)
		w := httptest.NewRecorder()
		status := service.serveScopedProxy(w, r, credservice.Identity{}, wire.APIHost, r.Method, r.URL, &scopedAudit{}, nil)
		if status != http.StatusServiceUnavailable || w.Header().Get(wire.ErrorHeader) != errcode.GithubNotConfigured.String() {
			t.Fatalf("scoped proxy refusal = %d, %s", status, w.Body)
		}
	})
}

func TestGitHubProxyAuthorizationFailureReasons(t *testing.T) {
	tokenPair := grants.Pair{Permission: githubpolicy.PermFull}
	cases := []struct {
		name               string
		err                error
		wantStatus         int
		wantCode           errcode.Code
		wantGrantMissingHd bool
		wantBodyContains   string
		forbidBodyContains string
	}{
		{
			name:               "locked",
			err:                credservice.ErrLocked,
			wantStatus:         http.StatusServiceUnavailable,
			wantCode:           errcode.Locked,
			wantBodyContains:   "Bxtion is locked.",
			forbidBodyContains: "Missing GitHub token grant",
		},
		{
			name:               "shutting_down",
			err:                credservice.ErrClosed,
			wantStatus:         http.StatusServiceUnavailable,
			wantCode:           errcode.ShuttingDown,
			wantBodyContains:   "shutting down",
			forbidBodyContains: "Missing GitHub token grant",
		},
		{
			name:               "store_fenced",
			err:                credservice.ErrStoreFenced,
			wantStatus:         http.StatusServiceUnavailable,
			wantCode:           errcode.StoreFenced,
			wantBodyContains:   "fenced",
			forbidBodyContains: "Missing GitHub token grant",
		},
		{
			name:               "certificate_expired",
			err:                credservice.ErrCertificateExpired,
			wantStatus:         http.StatusUnauthorized,
			wantCode:           errcode.CertificateExpired,
			wantBodyContains:   "outside its validity period",
			forbidBodyContains: "no longer has access",
		},
		{
			name:               "identity_inactive",
			err:                credservice.ErrInvalidSession,
			wantStatus:         http.StatusForbidden,
			wantCode:           errcode.IdentityInactive,
			wantBodyContains:   "no longer has access",
			forbidBodyContains: "Missing GitHub token grant",
		},
		{
			name:               "standing_limit",
			err:                credservice.ErrStandingLimit,
			wantStatus:         http.StatusTooManyRequests,
			wantCode:           errcode.LimitReached,
			wantBodyContains:   "Standing access limit",
			forbidBodyContains: "Missing GitHub token grant",
		},
		{
			name:               "active_identity_limit",
			err:                credservice.ErrActiveIdentityLimit,
			wantStatus:         http.StatusTooManyRequests,
			wantCode:           errcode.LimitReached,
			wantBodyContains:   "too many active identities",
			forbidBodyContains: "Missing GitHub token grant",
		},
		{
			name:               "config_changed",
			err:                credservice.ErrConfigChanged,
			wantStatus:         http.StatusConflict,
			wantCode:           errcode.AccessChanged,
			wantBodyContains:   "Access changed",
			forbidBodyContains: "Missing GitHub token grant",
		},
		{
			name: "no_slot_wrapped_missing_grant_refused",
			err: fmt.Errorf("%w: %w", credservice.ErrInvalidSession, &credservice.MissingGrantError{
				Pair:   tokenPair,
				Pairs:  []grants.Pair{tokenPair},
				Advice: []credservice.PairAdvice{{Refused: true}},
			}),
			wantStatus:         http.StatusForbidden,
			wantCode:           errcode.PermissionDenied,
			wantGrantMissingHd: false,
			forbidBodyContains: wire.TokenGrantAdvice,
		},
		{
			name: "no_slot_wrapped_missing_grant_requestable",
			err: fmt.Errorf("%w: %w", credservice.ErrInvalidSession, &credservice.MissingGrantError{
				Pair:   tokenPair,
				Pairs:  []grants.Pair{tokenPair},
				Advice: []credservice.PairAdvice{{Refused: false}},
			}),
			wantStatus:         http.StatusForbidden,
			wantCode:           errcode.GrantMissing,
			wantGrantMissingHd: true,
			wantBodyContains:   wire.TokenGrantAdvice,
		},
		{
			name: "missing_grant_refused_by_policy",
			err: &credservice.MissingGrantError{
				Pair:   tokenPair,
				Pairs:  []grants.Pair{tokenPair},
				Advice: []credservice.PairAdvice{{Refused: true}},
			},
			wantStatus:         http.StatusForbidden,
			wantCode:           errcode.PermissionDenied,
			wantGrantMissingHd: false,
			forbidBodyContains: wire.TokenGrantAdvice,
		},
		{
			name: "missing_grant_requestable",
			err: &credservice.MissingGrantError{
				Pair:   tokenPair,
				Pairs:  []grants.Pair{tokenPair},
				Advice: []credservice.PairAdvice{{Refused: false}},
			},
			wantStatus:         http.StatusForbidden,
			wantCode:           errcode.GrantMissing,
			wantGrantMissingHd: true,
			wantBodyContains:   wire.TokenGrantAdvice,
		},
		{
			name:               "unexpected_error",
			err:                errors.New("boom"),
			wantStatus:         http.StatusInternalServerError,
			wantCode:           errcode.InternalError,
			wantBodyContains:   "could not authorize",
			forbidBodyContains: "Missing GitHub token grant",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			service := NewService(proxyTestAuthority{grant: t.Context(), authErr: tc.err}, auditlog.New(io.Discard, 10))
			r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, wire.Route, nil)
			r.Header.Set(wire.HostHeader, wire.APIHost)
			r.Header.Set(wire.MethodHeader, http.MethodGet)
			r.Header.Set(wire.TargetHeader, "/user")
			w := httptest.NewRecorder()
			status := service.serveProxy(w, r, credservice.Identity{})
			if status != tc.wantStatus {
				t.Fatalf("status = %d, want %d (body=%s)", status, tc.wantStatus, w.Body.String())
			}
			if got := w.Header().Get(wire.ErrorHeader); got != tc.wantCode.String() {
				t.Fatalf("%s = %q, want %q", wire.ErrorHeader, got, tc.wantCode.String())
			}
			gotMissingHdr := w.Header().Get(wire.TokenGrantMissingHeader) == "1"
			if gotMissingHdr != tc.wantGrantMissingHd {
				t.Fatalf("%s present = %v, want %v", wire.TokenGrantMissingHeader, gotMissingHdr, tc.wantGrantMissingHd)
			}
			var decoded struct {
				Error struct {
					Code    string `json:"code"`
					Message string `json:"message"`
				} `json:"error"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &decoded); err != nil {
				t.Fatalf("decode body %q: %v", w.Body.String(), err)
			}
			if decoded.Error.Code != tc.wantCode.String() {
				t.Fatalf("error.code = %q, want %q", decoded.Error.Code, tc.wantCode.String())
			}
			if tc.wantBodyContains != "" && !strings.Contains(decoded.Error.Message, tc.wantBodyContains) {
				t.Fatalf("message %q does not contain %q", decoded.Error.Message, tc.wantBodyContains)
			}
			if tc.forbidBodyContains != "" && strings.Contains(decoded.Error.Message, tc.forbidBodyContains) {
				t.Fatalf("message %q must not contain %q", decoded.Error.Message, tc.forbidBodyContains)
			}
		})
	}
}

func TestGitHubProxyTerminalOutcome(t *testing.T) {
	for _, tt := range []struct {
		name            string
		before          bool
		first           string
		second          string
		returnError     bool
		upstreamFailure bool
		bodyFailure     bool
		wantStatus      int
		wantResult      string
	}{
		{name: "caller canceled before dispatch", before: true, wantStatus: 408, wantResult: "interrupted"},
		{name: "caller canceled before forwarding response", first: "caller", wantStatus: 408, wantResult: "interrupted"},
		{name: "caller canceled then grant ended", first: "caller", second: "grant", returnError: true, wantStatus: 408, wantResult: "interrupted"},
		{name: "grant ended then caller canceled", first: "grant", second: "caller", returnError: true, wantStatus: 403, wantResult: "revoked"},
		{name: "upstream error", upstreamFailure: true, wantStatus: 502, wantResult: "upstream_error"},
		{name: "upstream error even when caller canceled", first: "caller", upstreamFailure: true, wantStatus: 502, wantResult: "upstream_error"},
		{name: "upstream body failure", bodyFailure: true, wantStatus: 200, wantResult: "upstream_error"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			caller, cancelCaller := context.WithCancel(t.Context())
			defer cancelCaller()
			grant, cancelGrant := context.WithCancel(t.Context())
			defer cancelGrant()
			log := auditlog.New(io.Discard, 10)
			upstream := roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if tt.before {
					t.Fatal("canceled request reached the provider")
				}
				for _, actor := range []string{tt.first, tt.second} {
					switch actor {
					case "caller":
						cancelCaller()
					case "grant":
						cancelGrant()
					default:
						continue
					}
					select {
					case <-r.Context().Done():
					case <-time.After(5 * time.Second):
						t.Fatal("provider context did not end")
					}
				}
				if tt.upstreamFailure {
					return nil, io.ErrUnexpectedEOF
				}
				if tt.returnError {
					return nil, r.Context().Err()
				}
				var body io.Reader = http.NoBody
				if tt.bodyFailure {
					body = iotest.ErrReader(io.ErrUnexpectedEOF)
				}
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(body)}, nil
			})
			service := NewService(proxyTestAuthority{grant: grant}, log, WithHTTPClient(&http.Client{Transport: upstream}))
			r := httptest.NewRequestWithContext(caller, http.MethodPost, wire.Route, nil)
			r.Header.Set(wire.HostHeader, wire.APIHost)
			r.Header.Set(wire.MethodHeader, http.MethodGet)
			r.Header.Set(wire.TargetHeader, "/fixture")
			w := httptest.NewRecorder()
			if tt.before {
				cancelCaller()
			}
			func() {
				defer func() {
					panicValue := recover()
					if tt.bodyFailure && panicValue != http.ErrAbortHandler || !tt.bodyFailure && panicValue != nil {
						t.Fatalf("unexpected delivery termination: %v", panicValue)
					}
				}()
				service.serveProxy(w, r, credservice.Identity{})
			}()
			events := log.Tail()
			if len(events) != 1 || events[0].Message != "github_proxy_request" {
				t.Fatalf("expected one terminal audit event, got %+v", events)
			}
			var result string
			for _, attr := range events[0].Attrs {
				if attr.Key == "result" {
					result = attr.Value
				}
			}
			if result != tt.wantResult || w.Code != tt.wantStatus {
				t.Fatalf("got %d %s, want %d %s", w.Code, result, tt.wantStatus, tt.wantResult)
			}
		})
	}
}
