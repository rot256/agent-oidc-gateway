package credservice

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/auditlog/logpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/enroll"
	"github.com/rot256/agent-oidc-gateway/internal/enrollproto"
	"github.com/rot256/agent-oidc-gateway/internal/errcode"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
)

type logsTestClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *logsTestClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *logsTestClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

func logsConfig(t *testing.T) *config.Config {
	t.Helper()
	cfg := concConfig(t)
	cfg.CredentialGroups["logs"] = []string{logpolicy.PermLogs}
	cfg.Access["logs"] = &config.AccessEntry{Principals: []string{"user:" + concApprover}}
	return cfg
}

// logLines decodes a /gw/v1/logs body into one JSON object per line.
func logLines(t *testing.T, body []byte) []map[string]any {
	t.Helper()
	var out []map[string]any
	for line := range bytes.SplitSeq(bytes.TrimSuffix(body, []byte("\n")), []byte("\n")) {
		if len(line) == 0 {
			continue
		}
		var entry map[string]any
		if err := json.Unmarshal(line, &entry); err != nil {
			t.Fatalf("log line %q is not JSON: %v", line, err)
		}
		out = append(out, entry)
	}
	return out
}

func hasLogEntry(lines []map[string]any, msg, principal string) bool {
	for _, l := range lines {
		if l["msg"] == msg && (principal == "" || l["principal_id"] == principal) {
			return true
		}
	}
	return false
}

func grantLogs(t *testing.T, m *Manager, peer *http.Request) *ApproveRequestResult {
	t.Helper()
	sub := controlResult[submission](t, control(m, t.Context(), peer, http.MethodPost, routeRequests,
		`{"pairs":[{"permission":"gateway:logs"}]}`), http.StatusOK)
	if sub.Status != RequestPending {
		t.Fatalf("gateway:logs request = %+v, want pending approval", sub)
	}
	return approveRequest(t, m, sub.RequestID)
}

func TestAgentLogsNeedsGrant(t *testing.T) {
	m := newConcManager(t, logsConfig(t))
	peer, _ := enrolled.Request(t, m.AgentHandler(), enrolled.Origin, enrolled.Token, "reader")

	p := controlProblem(t, control(m, t.Context(), peer, http.MethodGet, routeLogs, ""), http.StatusForbidden)
	if p.Code != errcode.GrantMissing || len(p.Need) != 1 || p.Need[0] != (GrantNeed{Permission: logpolicy.PermLogs}) {
		t.Fatalf("logs without a grant = %+v, want grant_missing naming gateway:logs", p)
	}

	// A grant for something else is not enough either.
	sign := controlResult[submission](t, control(m, t.Context(), peer, http.MethodPost, routeRequests,
		`{"pairs":[{"permission":"sign:commit"}]}`), http.StatusOK)
	approveRequest(t, m, sign.RequestID)
	p = controlProblem(t, control(m, t.Context(), peer, http.MethodGet, routeLogs, ""), http.StatusForbidden)
	if p.Code != errcode.GrantMissing || len(p.Need) != 1 || p.Need[0].Permission != logpolicy.PermLogs {
		t.Fatalf("logs with only sign:commit = %+v, want grant_missing naming gateway:logs", p)
	}

	rec := control(m, t.Context(), peer, http.MethodPost, routeLogs, "")
	if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != http.MethodGet {
		t.Fatalf("POST logs = %d Allow=%q", rec.Code, rec.Header().Get("Allow"))
	}
	if rec := control(m, t.Context(), peer, http.MethodGet, routeLogs+"?since=1h", ""); rec.Code != http.StatusBadRequest {
		t.Fatalf("logs with a query = %d, want 400", rec.Code)
	}
}

// Without a rule for gateway:logs, the denial says policy refuses it, so gw
// tells the agent to ask the human instead of printing a gw add that fails.
func TestAgentLogsNeedSaysPolicyRefuses(t *testing.T) {
	m := newConcManager(t, concConfig(t))
	peer, _ := enrolled.Request(t, m.AgentHandler(), enrolled.Origin, enrolled.Token, "reader")

	p := controlProblem(t, control(m, t.Context(), peer, http.MethodGet, routeLogs, ""), http.StatusForbidden)
	if p.Code != errcode.GrantMissing || len(p.Need) != 1 ||
		p.Need[0] != (GrantNeed{Permission: logpolicy.PermLogs, Refused: true}) {
		t.Fatalf("logs without a rule = %+v, want grant_missing naming gateway:logs as refused", p)
	}
}

func TestAgentLogsShowsAllAgentsInWindow(t *testing.T) {
	clock := &logsTestClock{now: time.Now()}
	var out bytes.Buffer
	log := auditlog.New(&out, 5, auditlog.WithClock(clock.Now))
	m, err := newTestManager(t, logsConfig(t), log)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	reader, _ := enrolled.Request(t, m.AgentHandler(), enrolled.Origin, enrolled.Token, "reader")
	other, _ := enrolled.Request(t, m.AgentHandler(), enrolled.Origin, enrolled.Token, "other")
	readerID := controlResult[CapabilitiesResult](t, control(m, t.Context(), reader, http.MethodGet, routeCapabilities, ""), http.StatusOK).PrincipalID
	otherID := controlResult[CapabilitiesResult](t, control(m, t.Context(), other, http.MethodGet, routeCapabilities, ""), http.StatusOK).PrincipalID

	log.Info("test_expired_event")
	clock.Advance(auditlog.WindowSpan + time.Minute)
	for range 10 { // more entries than the 5-entry tail holds
		control(m, t.Context(), other, http.MethodGet, routeCapabilities, "")
	}
	grantLogs(t, m, reader)

	rec := control(m, t.Context(), reader, http.MethodGet, routeLogs, "")
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/x-ndjson" ||
		rec.Header().Get(enrollproto.LogsTruncatedHeader) != "" {
		t.Fatalf("logs = %d %v: %s", rec.Code, rec.Header(), rec.Body)
	}
	if !strings.Contains(out.String(), rec.Body.String()) {
		t.Fatal("logs body is not the gateway's own output lines")
	}
	lines := logLines(t, rec.Body.Bytes())
	if hasLogEntry(lines, "test_expired_event", "") {
		t.Fatal("logs include an entry older than 24 hours")
	}
	otherControl := 0
	for _, l := range lines {
		if l["msg"] == "agent_control" && l["principal_id"] == otherID {
			otherControl++
		}
	}
	if otherControl != 10 {
		t.Fatalf("logs show %d of the other agent's 10 control entries", otherControl)
	}
	if !hasLogEntry(lines, "grant_approved", "") || !hasLogEntry(lines, "request_created", "") {
		t.Fatal("logs miss the reader's own request and approval")
	}

	// The read is itself logged, with the reader and its grant.
	lines = logLines(t, control(m, t.Context(), reader, http.MethodGet, routeLogs, "").Body.Bytes())
	if !hasLogEntry(lines, "gateway_logs_read", readerID) {
		t.Fatal("the first read is not in the log")
	}
	for _, l := range lines {
		if l["msg"] == "gateway_logs_read" && (l["grant"] == "" || l["lines"] == nil) {
			t.Fatalf("gateway_logs_read entry lacks the grant or size: %v", l)
		}
	}
}

func TestAgentLogsSizeLimit(t *testing.T) {
	log := auditlog.New(io.Discard, 0, auditlog.WithWindowMaxBytes(4096))
	m, err := newTestManager(t, logsConfig(t), log)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	reader, _ := enrolled.Request(t, m.AgentHandler(), enrolled.Origin, enrolled.Token, "reader")
	grantLogs(t, m, reader)
	for range 50 {
		control(m, t.Context(), reader, http.MethodGet, routeCapabilities, "")
	}
	rec := control(m, t.Context(), reader, http.MethodGet, routeLogs, "")
	if rec.Code != http.StatusOK || rec.Header().Get(enrollproto.LogsTruncatedHeader) != "true" {
		t.Fatalf("logs over the size limit = %d %v", rec.Code, rec.Header())
	}
	if rec.Body.Len() > 4096 || rec.Body.Len() == 0 {
		t.Fatalf("logs body is %d bytes, want 1..4096", rec.Body.Len())
	}
	lines := logLines(t, rec.Body.Bytes())
	if hasLogEntry(lines, "grant_approved", "") {
		t.Fatal("the oldest entries were kept past the size limit")
	}
}

// Requests without a verified client certificate or bootstrap token are
// logged to the output stream but kept out of the window, so a flood of them
// cannot push out the last 24 hours.
func TestAgentLogsWindowSurvivesUnauthenticatedFlood(t *testing.T) {
	var out bytes.Buffer
	var outMu sync.Mutex
	log := auditlog.New(&lockedWriter{mu: &outMu, w: &out}, 0, auditlog.WithWindowMaxBytes(16<<10))
	m, err := newTestManager(t, logsConfig(t), log)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	reader, _ := enrolled.Request(t, m.AgentHandler(), enrolled.Origin, enrolled.Token, "reader")
	grantLogs(t, m, reader)

	h := m.AgentHandler()
	for range 200 {
		for _, req := range []*http.Request{
			httptest.NewRequest(http.MethodGet, enrolled.Origin+routeCapabilities, nil),
			httptest.NewRequest(http.MethodGet, enrolled.Origin+routeLogs, nil),
			httptest.NewRequest(http.MethodPost, enrolled.Origin+enroll.RouteEnroll, strings.NewReader("{}")),
			httptest.NewRequest(http.MethodPost, enrolled.Origin+enroll.RouteEnrollCheck, strings.NewReader("{}")),
			httptest.NewRequest(http.MethodPost, enrolled.Origin+enroll.RouteRenew, strings.NewReader("{}")),
		} {
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("%s %s without credentials = %d, want 401", req.Method, req.URL.Path, rec.Code)
			}
		}
		bad := httptest.NewRequest(http.MethodPost, enrolled.Origin+enroll.RouteEnroll, strings.NewReader("{}"))
		bad.Header.Set("Authorization", "Bearer not-a-bootstrap-token")
		h.ServeHTTP(httptest.NewRecorder(), bad)
	}
	outMu.Lock()
	written := out.String()
	outMu.Unlock()
	if strings.Count(written, `"outcome":"unauthorized"`) < 600 || strings.Count(written, `"principal_id":"","status":401`) < 400 {
		t.Fatal("the unauthenticated requests are missing from the output stream")
	}

	rec := control(m, t.Context(), reader, http.MethodGet, routeLogs, "")
	if rec.Code != http.StatusOK || rec.Header().Get(enrollproto.LogsTruncatedHeader) != "" {
		t.Fatalf("logs after the flood = %d %v, want the untruncated window", rec.Code, rec.Header())
	}
	lines := logLines(t, rec.Body.Bytes())
	if !hasLogEntry(lines, "grant_approved", "") || !hasLogEntry(lines, "request_created", "") {
		t.Fatal("the flood pushed the reader's request and approval out of the window")
	}
	for _, l := range lines {
		if l["status"] == float64(http.StatusUnauthorized) || l["outcome"] == "unauthorized" {
			t.Fatalf("window holds an unauthenticated line: %v", l)
		}
	}
}

type lockedWriter struct {
	mu *sync.Mutex
	w  io.Writer
}

func (w *lockedWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.w.Write(p)
}

// logsDenied checks that a logs read was refused and disclosed no log line.
func logsDenied(t *testing.T, rec *httptest.ResponseRecorder, what string) {
	t.Helper()
	if rec.Code == http.StatusOK || rec.Header().Get("Content-Type") == "application/x-ndjson" ||
		bytes.Contains(rec.Body.Bytes(), []byte(`"msg":`)) {
		t.Fatalf("logs %s = %d %v: %s, want a refusal without log lines", what, rec.Code, rec.Header(), rec.Body)
	}
}

// Log access ends with the grant: revoked by the approver, expired, or
// released by the agent.
func TestAgentLogsEndWithGrant(t *testing.T) {
	for _, end := range []string{"revoke", "expire", "release"} {
		t.Run(end, func(t *testing.T) {
			clock := &logsTestClock{now: time.Now()}
			log := auditlog.New(io.Discard, 0, auditlog.WithClock(clock.Now))
			m, err := newTestManager(t, logsConfig(t), log, WithClock(clock.Now))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = m.Close() })
			reader, _ := enrolled.Request(t, m.AgentHandler(), enrolled.Origin, enrolled.Token, "reader")
			approved := grantLogs(t, m, reader)
			if rec := control(m, t.Context(), reader, http.MethodGet, routeLogs, ""); rec.Code != http.StatusOK {
				t.Fatalf("logs with the grant = %d: %s", rec.Code, rec.Body)
			}
			switch end {
			case "revoke":
				auth, err := m.Authorize(WithoutGrantActivity(t.Context()), admitTestPeer(t, m, reader), logpolicy.Pair())
				if err != nil {
					t.Fatal(err)
				}
				if err := m.RevokeGrant(t.Context(), auth.SessionID, auth.GrantID, concApprover, nil); err != nil {
					t.Fatal(err)
				}
			case "expire":
				clock.Advance(approved.ExpiresAt.Sub(clock.Now()) + time.Second)
			case "release":
				controlResult[releaseResult](t, control(m, t.Context(), reader, http.MethodPost, routeRelease,
					`{"grant_ids":["`+approved.GrantID+`"]}`), http.StatusOK)
			}
			rec := control(m, t.Context(), reader, http.MethodGet, routeLogs, "")
			logsDenied(t, rec, "after "+end)
			if end != "expire" {
				if p := controlProblem(t, rec, http.StatusForbidden); p.Code != errcode.GrantMissing {
					t.Fatalf("logs after %s = %+v, want grant_missing", end, p)
				}
			}
		})
	}
}

// revokeOnWrite revokes the reader's gateway:logs grant while the gateway
// writes the gateway_logs_read line, after the read took its snapshot and
// before it sends the response.
type revokeOnWrite struct {
	mu     sync.Mutex
	revoke func() error
	err    error
	done   bool
}

func (w *revokeOnWrite) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.revoke != nil && !w.done && bytes.Contains(p, []byte(`"msg":"gateway_logs_read"`)) {
		w.done = true
		res := make(chan error, 1)
		go func() { res <- w.revoke() }()
		select {
		case w.err = <-res:
		case <-time.After(10 * time.Second):
			w.err = errors.New("revocation blocked on the log write")
		}
	}
	return len(p), nil
}

// A grant revoked after the read took its snapshot, while the read is being
// logged, yields no log lines.
func TestAgentLogsRevokedBeforeWriteSendsNothing(t *testing.T) {
	out := &revokeOnWrite{}
	log := auditlog.New(out, 0)
	m, err := newTestManager(t, logsConfig(t), log)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	reader, _ := enrolled.Request(t, m.AgentHandler(), enrolled.Origin, enrolled.Token, "reader")
	grantLogs(t, m, reader)
	auth, err := m.Authorize(WithoutGrantActivity(t.Context()), admitTestPeer(t, m, reader), logpolicy.Pair())
	if err != nil {
		t.Fatal(err)
	}
	out.mu.Lock()
	out.revoke = func() error {
		return m.RevokeGrant(context.Background(), auth.SessionID, auth.GrantID, concApprover, nil)
	}
	out.mu.Unlock()

	rec := control(m, t.Context(), reader, http.MethodGet, routeLogs, "")
	out.mu.Lock()
	done, revokeErr := out.done, out.err
	out.mu.Unlock()
	if !done || revokeErr != nil {
		t.Fatalf("revocation during the read: ran=%v err=%v", done, revokeErr)
	}
	logsDenied(t, rec, "revoked during the read")
}

// deadlineRecorder records the write deadlines a handler sets.
type deadlineRecorder struct {
	*httptest.ResponseRecorder
	deadlines []time.Time
}

func (r *deadlineRecorder) SetWriteDeadline(d time.Time) error {
	r.deadlines = append(r.deadlines, d)
	return nil
}

// The logs response may be 32 MiB: it gets its own write deadline instead of
// the listener's 30 seconds, which a link below about 9 Mbit/s cannot meet.
func TestAgentLogsExtendsWriteDeadline(t *testing.T) {
	m := newConcManager(t, logsConfig(t))
	reader, _ := enrolled.Request(t, m.AgentHandler(), enrolled.Origin, enrolled.Token, "reader")
	grantLogs(t, m, reader)

	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, enrolled.Origin+routeLogs, nil)
	req.TLS = reader.TLS
	rec := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
	start := time.Now()
	m.AgentHandler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("logs = %d: %s", rec.Code, rec.Body)
	}
	if len(rec.deadlines) == 0 {
		t.Fatal("the logs route kept the listener's write deadline")
	}
	d := rec.deadlines[0]
	if d.Before(start.Add(enrollproto.LogsTransferTimeout)) || d.After(time.Now().Add(enrollproto.LogsTransferTimeout)) {
		t.Fatalf("logs write deadline = %v after the request, want %v", d.Sub(start), enrollproto.LogsTransferTimeout)
	}
}

// revokingRecorder revokes the grant once the first log line is written.
type revokingRecorder struct {
	*httptest.ResponseRecorder
	revoke  func() error
	err     error
	revoked bool
}

func (r *revokingRecorder) Write(p []byte) (int, error) {
	n, err := r.ResponseRecorder.Write(p)
	if !r.revoked {
		r.revoked = true
		r.err = r.revoke()
	}
	return n, err
}

// A grant revoked while the log is being sent stops the transfer short of
// its Content-Length.
func TestAgentLogsStopWhenGrantEndsMidStream(t *testing.T) {
	m := newConcManager(t, logsConfig(t))
	reader, _ := enrolled.Request(t, m.AgentHandler(), enrolled.Origin, enrolled.Token, "reader")
	grantLogs(t, m, reader)
	auth, err := m.Authorize(WithoutGrantActivity(t.Context()), admitTestPeer(t, m, reader), logpolicy.Pair())
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, enrolled.Origin+routeLogs, nil)
	req.TLS = reader.TLS
	rec := &revokingRecorder{ResponseRecorder: httptest.NewRecorder(), revoke: func() error {
		return m.RevokeGrant(context.Background(), auth.SessionID, auth.GrantID, concApprover, nil)
	}}
	m.AgentHandler().ServeHTTP(rec, req)
	if !rec.revoked || rec.err != nil {
		t.Fatalf("revocation mid-stream: ran=%v err=%v", rec.revoked, rec.err)
	}
	want, err := strconv.Atoi(rec.Header().Get("Content-Length"))
	if err != nil || want == 0 {
		t.Fatalf("Content-Length = %q", rec.Header().Get("Content-Length"))
	}
	if lines := bytes.Count(rec.Body.Bytes(), []byte("\n")); lines != 1 || rec.Body.Len() >= want {
		t.Fatalf("sent %d lines, %d of %d bytes after the grant was revoked, want only the first line", lines, rec.Body.Len(), want)
	}
}

// An approval-free gateway:logs rule approves gw add instantly and creates a
// grant, but is never standing access: without that grant the log stays
// refused (rule 50).
func TestAgentLogsApprovalFreeNeedsGrant(t *testing.T) {
	cfg := concConfig(t)
	cfg.CredentialGroups["logs"] = []string{logpolicy.PermLogs}
	cfg.Access["logs"] = &config.AccessEntry{None: true}
	m := newConcManager(t, cfg)
	peer, _ := enrolled.Request(t, m.AgentHandler(), enrolled.Origin, enrolled.Token, "reader")
	ctx := t.Context()

	refused := func(when string) {
		t.Helper()
		p := controlProblem(t, control(m, ctx, peer, http.MethodGet, routeLogs, ""), http.StatusForbidden)
		if p.Code != errcode.GrantMissing || len(p.Need) != 1 || p.Need[0] != (GrantNeed{Permission: logpolicy.PermLogs}) {
			t.Fatalf("logs %s = %+v, want grant_missing naming gateway:logs", when, p)
		}
	}
	refused("before gw add")

	// gw caps lists the rule as instant, never as standing access.
	caps := controlResult[CapabilitiesResult](t, control(m, ctx, peer, http.MethodGet, routeCapabilities, ""), http.StatusOK)
	logsRule := config.RuleSummary{Permission: logpolicy.PermLogs}
	if slices.Contains(caps.Standing, logsRule) || !slices.Contains(caps.Instant, logsRule) {
		t.Fatalf("capabilities standing = %v, instant = %v, want gateway:logs instant only", caps.Standing, caps.Instant)
	}

	sub := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
		`{"pairs":[{"permission":"gateway:logs"}]}`), http.StatusOK)
	if sub.Status != RequestApproved || len(sub.Pairs) != 1 || sub.Pairs[0].Outcome != "new" || sub.Pairs[0].GrantID == "" {
		t.Fatalf("approval-free gateway:logs request = %+v, want an instant grant", sub)
	}
	if rec := control(m, ctx, peer, http.MethodGet, routeLogs, ""); rec.Code != http.StatusOK {
		t.Fatalf("logs with the instant grant = %d: %s", rec.Code, rec.Body)
	}

	out := controlResult[releaseResult](t, control(m, ctx, peer, http.MethodPost, routeRelease,
		`{"pairs":[{"permission":"gateway:logs"}]}`), http.StatusOK)
	if len(out.ReleasedGrantIDs) != 1 || out.ReleasedGrantIDs[0] != sub.Pairs[0].GrantID {
		t.Fatalf("release gateway:logs = %+v", out)
	}
	refused("after the grant was released")
}
