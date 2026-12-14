package github

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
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
}

func (a proxyTestAuthority) IsLocked() bool { return false }

func (a proxyTestAuthority) Config() *config.Config {
	return &config.Config{GitHub: githubpolicy.GitHubConfig{
		Token: secret.New("fixture-proxy-token"), APIBaseURL: a.apiBase,
	}}
}

func (a proxyTestAuthority) Authorize(context.Context, credservice.Identity, grants.Pair) (*credservice.AuthorizationResult, error) {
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
		status := service.serveScopedProxy(w, r, credservice.Identity{}, wire.APIHost, r.Method, r.URL, &scopedAudit{})
		if status != http.StatusServiceUnavailable || w.Header().Get(wire.ErrorHeader) != errcode.GithubNotConfigured.String() {
			t.Fatalf("scoped proxy refusal = %d, %s", status, w.Body)
		}
	})
	w := httptest.NewRecorder()
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, wire.Route, nil)
	if status := service.checkProxy(w, r, credservice.Identity{}); status != http.StatusServiceUnavailable {
		t.Fatalf("proxy check = %d, %s", status, w.Body)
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
