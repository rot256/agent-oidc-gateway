package github

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/errcode"
	"github.com/rot256/agent-oidc-gateway/internal/ghproxy/wire"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/gwcompat"
	"github.com/rot256/agent-oidc-gateway/internal/logtext"
)

// WithProxyOrigins supplies trusted fake origin URLs for transport tests.
func WithProxyOrigins(origins map[string]string) Option {
	return func(s *Service) { s.proxyOrigins = origins }
}

func (s *Service) proxyAuthorization(ctx context.Context, identity credservice.Identity, method, host, path string) (*credservice.AuthorizationResult, error) {
	// Only the bounded path goes to the decider. Query strings, headers and
	// bodies may contain private data unrelated to this access decision.
	ctx = credservice.WithGitHubOperation(ctx, auditlog.HTTPMethod(method)+" "+host+path, nil)
	return s.auth.Authorize(ctx, identity, grants.Pair{Permission: githubpolicy.PermFull})
}

func wantsScopedProxy(r *http.Request) bool {
	modes := r.Header.Values(wire.ModeHeader)
	return len(modes) == 1 && modes[0] == wire.ScopedReads
}

func proxyRefusal(w http.ResponseWriter, status int, code errcode.Code, message string) int {
	wire.Reject(w, status, code, message)
	return status
}

func proxyGrantRefusal(w http.ResponseWriter, err error) int {
	var missing *credservice.MissingGrantError
	var autoRL *credservice.AutoDecideRateLimitError
	switch {
	case errors.Is(err, credservice.ErrLocked):
		return proxyRefusal(w, http.StatusServiceUnavailable, errcode.Locked, "Baxter is locked.")
	case errors.Is(err, credservice.ErrClosed):
		return proxyRefusal(w, http.StatusServiceUnavailable, errcode.ShuttingDown, "Baxter is shutting down.")
	case errors.Is(err, credservice.ErrStoreFenced):
		return proxyRefusal(w, http.StatusServiceUnavailable, errcode.StoreFenced, "The namespace store is fenced pending operator verification.")
	case errors.Is(err, credservice.ErrCertificateExpired):
		return proxyRefusal(w, http.StatusUnauthorized, errcode.CertificateExpired, "The client certificate is outside its validity period.")
	case errors.As(err, &missing):
		advice := missing.AdviceFor(0)
		if advice.RequiresIntent {
			return proxyRefusal(w, http.StatusForbidden, errcode.GrantMissing, credservice.MissingGrantMessage(missing.Pair, advice))
		}
		if advice.Refused {
			return proxyRefusal(w, http.StatusForbidden, errcode.PermissionDenied, credservice.MissingGrantMessage(missing.Pair, advice))
		}
		w.Header().Set(wire.TokenGrantMissingHeader, "1")
		return proxyRefusal(w, http.StatusForbidden, errcode.GrantMissing, wire.TokenGrantMissingMessage+" "+wire.TokenGrantAdvice)
	case errors.Is(err, credservice.ErrInvalidSession):
		return proxyRefusal(w, http.StatusForbidden, errcode.IdentityInactive, "This identity no longer has access.")
	case errors.As(err, &autoRL):
		w.Header().Set("Retry-After", strconv.Itoa(autoRL.RetryAfterSeconds()))
		return proxyRefusal(w, http.StatusTooManyRequests, errcode.LimitReached, autoRL.Error())
	case errors.Is(err, credservice.ErrStandingLimit):
		return proxyRefusal(w, http.StatusTooManyRequests, errcode.LimitReached, "Standing access limit reached: all 512 of this identity's standing access records are in use by running operations or bearers. Try again when one ends.")
	case errors.Is(err, credservice.ErrActiveIdentityLimit):
		return proxyRefusal(w, http.StatusTooManyRequests, errcode.LimitReached, "This client has too many active identities. Release unused access and try again.")
	case errors.Is(err, credservice.ErrConfigChanged):
		return proxyRefusal(w, http.StatusConflict, errcode.AccessChanged, "Access changed during the request. Check capabilities and try again.")
	case errors.Is(err, credservice.ErrAccessDenied):
		w.Header().Set(wire.TokenGrantMissingHeader, "1")
		return proxyRefusal(w, http.StatusForbidden, errcode.GrantMissing, wire.TokenGrantMissingMessage+" "+wire.TokenGrantAdvice)
	default:
		return proxyRefusal(w, http.StatusInternalServerError, errcode.InternalError, "Baxter could not authorize the GitHub proxy request.")
	}
}

func (s *Service) proxyConfig(w http.ResponseWriter) (*githubpolicy.GitHubConfig, int) {
	cfg, _, err := s.githubConfig()
	if err != nil {
		return nil, proxyRefusal(w, http.StatusServiceUnavailable, errcode.GithubNotConfigured, "GitHub is not configured.")
	}
	if cfg.EffectiveAPIBaseURL() != githubpolicy.DefaultGitHubAPIBaseURL {
		return nil, proxyRefusal(w, http.StatusServiceUnavailable, errcode.GithubNotConfigured, "The native GitHub proxy requires the github.com API base URL.")
	}
	return cfg, 0
}

func (s *Service) serveProxy(w http.ResponseWriter, r *http.Request, identity credservice.Identity) (status int) {
	var (
		host, method, path string
		sessionID, grantID string
		outcome            = "refused"
	)
	var scoped *scopedAudit
	requestID := rand.Text()
	w.Header().Set("X-Request-Id", requestID)
	defer func() {
		var scopeFields []any
		if scoped != nil {
			sessionID, grantID, path, outcome = scoped.session, scoped.grant, scoped.path, scoped.result
			if status == 0 {
				status = scoped.status
			}
			scopeFields = []any{"operation", scoped.operation, "repo_id", scoped.repoID, "related", scoped.related}
		}
		fields := []any{"request", requestID,
			"principal_id", identity.ID(), "session", sessionID, "grant", grantID,
			"method", auditlog.HTTPMethod(method), "host", host, "path", path,
			"status", status, "result", outcome}
		s.logInfo(identity.Client(), "github_proxy_request", append(fields, scopeFields...)...)
	}()

	for _, key := range []string{wire.HostHeader, wire.MethodHeader, wire.TargetHeader} {
		if len(r.Header.Values(key)) != 1 {
			return proxyRefusal(w, http.StatusBadRequest, errcode.InvalidRequest, "Expected one GitHub proxy request target.")
		}
	}
	host = r.Header.Get(wire.HostHeader)
	if !wire.AllowedHost(host) {
		host = "other"
		return proxyRefusal(w, http.StatusForbidden, errcode.GithubProxyHost, wire.ErrHost.Error())
	}
	method = r.Header.Get(wire.MethodHeader)
	target, err := url.ParseRequestURI(r.Header.Get(wire.TargetHeader))
	if err != nil || target.IsAbs() || target.Host != "" || !strings.HasPrefix(target.Path, "/") ||
		method == "" || method == http.MethodConnect || method == "PRI" {
		return proxyRefusal(w, http.StatusBadRequest, errcode.InvalidRequest, "Invalid GitHub proxy request.")
	}
	// Only fall back before forwarding any upstream traffic.
	full := func(auth *credservice.AuthorizationResult) int {
		scoped = nil
		sessionID, grantID = auth.SessionID, auth.GrantID
		cfg, status := s.proxyConfig(w)
		if status != 0 {
			return status
		}
		token := strings.TrimSpace(cfg.Token.Reveal())
		redactor := wire.NewRedactor(token)
		path = logtext.EscapeHashed(redactor.String(target.EscapedPath()), 512)
		ctx, cancel := auth.BindContext(r.Context())
		defer cancel()
		fail := func(err error) int {
			outcome = proxyCancellationOutcome(ctx, err)
			switch outcome {
			case "revoked":
				return proxyGrantRefusal(w, credservice.ErrAccessDenied)
			case "interrupted":
				return proxyRequestInterrupted(w)
			default:
				outcome = "upstream_error"
				return proxyRefusal(w, http.StatusBadGateway, errcode.UpstreamError, "GitHub proxy request failed.")
			}
		}
		stopped := func() int {
			// The grant's Done channel can close before its synchronous
			// request cancellation callback runs.
			grantEnded := isAuthEnded(auth)
			if err := ctx.Err(); err != nil {
				return fail(err)
			}
			if grantEnded {
				outcome = "revoked"
				return proxyGrantRefusal(w, credservice.ErrAccessDenied)
			}
			return 0
		}

		controller := http.NewResponseController(w)
		_ = controller.SetReadDeadline(time.Time{})
		_ = controller.SetWriteDeadline(time.Time{})
		if r.ProtoMajor == 1 && r.ContentLength != 0 {
			if err := controller.EnableFullDuplex(); err != nil {
				return proxyRefusal(w, http.StatusInternalServerError, errcode.InternalError, "Baxter could not open the request stream.")
			}
		}
		base := "https://" + host
		if override := s.proxyOrigins[host]; override != "" {
			base = override
		}
		var body io.Reader
		if r.ContentLength != 0 {
			body = r.Body
		}
		out, err := http.NewRequestWithContext(ctx, method, base+target.RequestURI(), body)
		if err != nil {
			return proxyRefusal(w, http.StatusBadRequest, errcode.InvalidRequest, "Invalid GitHub proxy request.")
		}
		out.ContentLength = r.ContentLength
		wire.CopyHeaders(out.Header, r.Header)
		// The response token fence must see the actual representation. Ask
		// GitHub for identity coding and refuse unexpected transfer encodings.
		out.Header.Set("Accept-Encoding", "identity")
		if host == wire.GitHost {
			out.SetBasicAuth("x-access-token", token)
		} else {
			out.Header.Set("Authorization", "Bearer "+token)
		}
		if status := stopped(); status != 0 {
			return status
		}
		resp, err := s.proxyRoundTrip(out, host)
		if err != nil {
			return fail(err)
		}
		defer resp.Body.Close()
		if encoding := strings.TrimSpace(resp.Header.Get("Content-Encoding")); encoding != "" && !strings.EqualFold(encoding, "identity") {
			outcome = "upstream_encoding"
			return proxyRefusal(w, http.StatusBadGateway, errcode.UpstreamError, "GitHub returned an unsupported content encoding.")
		}
		if status := stopped(); status != 0 {
			return status
		}

		watchDone := make(chan struct{})
		stop := context.AfterFunc(ctx, func() {
			defer close(watchDone)
			now := time.Now()
			_ = controller.SetReadDeadline(now)
			_ = controller.SetWriteDeadline(now)
		})
		defer func() {
			if !stop() {
				<-watchDone
			}
		}()

		headers := make(http.Header)
		wire.CopyHeaders(headers, resp.Header)
		for name, values := range headers {
			if redactor.String(name) != name {
				continue
			}
			for _, value := range values {
				w.Header().Add(name, redactor.String(value))
			}
		}
		w.Header().Set("Cache-Control", "no-store")
		status = resp.StatusCode
		w.WriteHeader(status)
		outcome = deliverProxyResponse(wire.FlushWriter{Context: ctx, ResponseWriter: w, ResponseController: controller}, redactor, resp.Body)
		if outcome != "complete" {
			// Incomplete transfers must not end as successful HTTP messages.
			panic(http.ErrAbortHandler)
		}
		return status
	}
	if host != wire.GitHost && wantsScopedProxy(r) {
		scoped = &scopedAudit{result: "refused"}
		return s.serveScopedProxy(w, r, identity, host, method, target, scoped, full)
	}
	if gwcompat.Check(r.Context()) != nil {
		return gwcompat.Reject(w)
	}
	cfg, status := s.proxyConfig(w)
	if status != 0 {
		return status
	}
	redactor := wire.NewRedactor(strings.TrimSpace(cfg.Token.Reveal()))
	path = logtext.EscapeHashed(redactor.String(target.EscapedPath()), 512)
	auth, err := s.proxyAuthorization(r.Context(), identity, method, host, path)
	if err != nil {
		if proxyCancellationOutcome(r.Context(), err) == "interrupted" {
			outcome = "interrupted"
			return proxyRequestInterrupted(w)
		}
		return proxyGrantRefusal(w, err)
	}
	return full(auth)
}

func proxyRequestInterrupted(w http.ResponseWriter) int {
	return proxyRefusal(w, http.StatusRequestTimeout, errcode.RequestInterrupted, "The GitHub proxy request was interrupted.")
}

// proxyCancellationOutcome uses the first cancellation on the bound context.
// When a transport error is available, check that it came from that signal.
// A provider failure can occur even if the caller disconnects soon afterward.
func proxyCancellationOutcome(ctx context.Context, err error) string {
	cause := context.Cause(ctx)
	if cause == nil || (err != nil && !errors.Is(err, cause) && !errors.Is(err, ctx.Err())) {
		return ""
	}
	if errors.Is(cause, credservice.ErrAccessDenied) {
		return "revoked"
	}
	return "interrupted"
}

type proxyDeliveryWriter struct {
	wire.FlushWriter
	failed bool
}

func (w *proxyDeliveryWriter) Write(p []byte) (int, error) {
	n, err := w.FlushWriter.Write(p)
	w.failed = err != nil
	return n, err
}

func deliverProxyResponse(dst wire.FlushWriter, redactor wire.Redactor, src io.Reader) string {
	interrupted := func() string {
		if outcome := proxyCancellationOutcome(dst.Context, nil); outcome != "" {
			return outcome
		}
		return "interrupted"
	}
	if dst.Context.Err() != nil || dst.Flush() != nil {
		return interrupted()
	}
	writer := proxyDeliveryWriter{FlushWriter: dst}
	if err := redactor.Copy(&writer, src); err != nil {
		if writer.failed {
			return interrupted()
		}
		if outcome := proxyCancellationOutcome(dst.Context, err); outcome != "" {
			return outcome
		}
		return "upstream_error"
	}
	if dst.Context.Err() != nil || dst.Flush() != nil || dst.Context.Err() != nil {
		return interrupted()
	}
	return "complete"
}

func (s *Service) proxyRoundTrip(request *http.Request, host string) (*http.Response, error) {
	inStorage := false
	for range 10 {
		resp, err := s.apiClient.Transport.RoundTrip(request)
		if err != nil {
			return nil, err
		}
		if resp.StatusCode == http.StatusSwitchingProtocols {
			_ = resp.Body.Close()
			return nil, ErrUpstream
		}
		location := resp.Header.Get("Location")
		if resp.StatusCode < 300 || resp.StatusCode >= 400 || location == "" {
			return resp, nil
		}
		next, err := request.URL.Parse(location)
		if err != nil || next.Scheme != "https" || next.User != nil ||
			(next.Port() != "" && next.Port() != "443") {
			_ = resp.Body.Close()
			return nil, ErrRedirectBlocked
		}
		storage := isGitHubStorage(next.Hostname())
		if !inStorage && (wire.AllowedHost(next.Hostname()) || (host == wire.GitHost && !storage)) {
			// Git follows repository redirects through its proxy. The
			// listener refuses CONNECT for foreign hosts before any
			// upstream request can be made through Baxter.
			return resp, nil
		}
		_ = resp.Body.Close()
		if (request.Method != http.MethodGet && request.Method != http.MethodHead) ||
			!storage {
			return nil, ErrRedirectBlocked
		}
		nextRequest, err := http.NewRequestWithContext(request.Context(), request.Method, next.String(), nil)
		if err != nil {
			return nil, err
		}
		if override := s.proxyOrigins[next.Hostname()]; override != "" {
			nextRequest.URL, err = url.Parse(override + next.RequestURI())
			if err != nil {
				return nil, err
			}
		}
		nextRequest.Header.Set("Accept-Encoding", "identity")
		if value := request.Header.Get("Range"); value != "" {
			nextRequest.Header.Set("Range", value)
		}
		// Signed storage receives no GitHub credentials or caller headers.
		inStorage = true
		request = nextRequest
	}
	return nil, ErrRedirectBlocked
}

func isGitHubStorage(host string) bool {
	switch host {
	case "release-assets.githubusercontent.com", "objects.githubusercontent.com",
		"github-releases.githubusercontent.com", "codeload.github.com", "pipelines.actions.githubusercontent.com":
		return true
	default:
		// Actions publishes artifacts on GitHub-managed Azure Blob
		// endpoints. These are followed only after a trusted GitHub
		// response and without credentials.
		if label, ok := strings.CutSuffix(host, ".blob.core.windows.net"); ok {
			return label != "" && !strings.Contains(label, ".")
		}
		return false
	}
}
