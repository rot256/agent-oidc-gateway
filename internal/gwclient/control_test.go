package gwclient

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode"

	"github.com/quic-go/quic-go/http3"

	"github.com/rot256/agent-oidc-gateway/internal/testfixture/quictest"

	"golang.org/x/crypto/ssh"

	"github.com/rot256/agent-oidc-gateway/internal/agentpki"
	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/aws"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/enrollproto"
	"github.com/rot256/agent-oidc-gateway/internal/errcode"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/hcloudproxy/hetznerpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/namestore"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/tlsutil"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
)

func TestSanitizeDisplayAndMultilineAndCapabilities(t *testing.T) {
	// 1. Single-line SanitizeDisplayText: visibly escapes 7-bit & 8-bit control
	// characters, line breaks, tabs, Unicode Cf/BiDi overrides, and literal
	// backslashes so no raw control/format runes reach terminal output.
	rawSingle := "err " +
		"\x1b[31mRED\x1b[0m \u009b32mGREEN\u009b0m " +
		"\x1b]8;;https://evil.example\x07CLICK\x1b]8;;\x07 " +
		"\u009d0;EVIL_TITLE\u009c\u202eRTL\u2066LRI\r\nok\tline2\rcr\u2028sep"
	gotSingle := SanitizeDisplayText(rawSingle)
	for _, r := range gotSingle {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\r' || r == '\n' || r == '\t' || r == '\u2028' || r == '\u2029' {
			t.Fatalf("SanitizeDisplayText emitted raw unsafe rune U+%04X in %q", r, gotSingle)
		}
	}
	for _, want := range []string{`\x1b[31mRED\x1b[0m`, `\u009b32mGREEN\u009b0m`, `\x07CLICK`, `\u009d0;EVIL_TITLE\u009c`, `\u202eRTL\u2066LRI`, `\r\nok\tline2\rcr\u2028sep`} {
		if !strings.Contains(gotSingle, want) {
			t.Fatalf("SanitizeDisplayText missing %q in %q", want, gotSingle)
		}
	}

	// 2. Multiline SanitizeMultilineDisplayText: preserves LF and TAB for
	// Markdown while visibly escaping CR (so CRLF renders distinctly from LF
	// and bare CR is escaped), U+2028/U+2029, C0/C1 controls, BiDi overrides,
	// and literal backslashes.
	rawDoc := "# Heading\r\n\t- item\n" +
		"unclosed \x1b]0;spoofed title\n" +
		"next \x1b[31mred\x1b[0m \u009b1mbold\u009b0m \u202ebidi\roverwrite\u2029end\n"
	gotDoc := SanitizeMultilineDisplayText(rawDoc)
	for _, r := range gotDoc {
		if r == '\n' || r == '\t' {
			continue
		}
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\r' || r == '\u2028' || r == '\u2029' {
			t.Fatalf("SanitizeMultilineDisplayText emitted raw unsafe rune U+%04X in %q", r, gotDoc)
		}
	}
	for _, want := range []string{`# Heading\r` + "\n\t- item\n", `unclosed \x1b]0;spoofed title` + "\n", `next \x1b[31mred\x1b[0m \u009b1mbold\u009b0m \u202ebidi\roverwrite\u2029end` + "\n"} {
		if !strings.Contains(gotDoc, want) {
			t.Fatalf("SanitizeMultilineDisplayText missing %q in %q", want, gotDoc)
		}
	}

	// 3. SanitizeCapabilities escapes controls and BiDi overrides across all fields.
	scopeSlice := []string{"staging[env=dev]\u202e"}
	caps := CapabilitiesResponse{
		GatewayVersion: "v0.1.0",
		MinGWVersion:   "v0.1.1\x1b[31m",
		PrincipalID:    "sha256:abc\x1b[31m",
		Name:           "app\u202e",
		Client:         "dev\rclient",
		Permissions: []PermissionCapability{{
			Permission:     "token:use",
			Description:    "Forward\u009b31m",
			TargetFormat:   "NAME@https://HOST\r",
			TargetKind:     "required\r",
			TargetSyntax:   "<secret>@https://<host>\x1b[31m",
			TargetNote:     "note\u202e",
			TargetExamples: []string{"example.com\x07"},
		}},
		CommitIdentity: &CommitIdentityCapability{
			Name:  "Signer\u202e",
			Email: "signer@example.com\x07",
		},
		Secrets: []SecretCapability{{
			Name:         "api",
			Destinations: []string{"https://api.example.com"},
			Description:  "Forwarding secret\x1b[0m",
		}},
		LiveGrants: []RequestPairResult{{
			Permission: "hcloud:write",
			Target:     "staging",
			Scope:      &scopeSlice,
			GrantID:    "gr_123",
			Lifetime:   "1h",
		}},
	}
	cleanCaps := SanitizeCapabilities(caps)
	encoded, err := json.Marshal(cleanCaps)
	if err != nil {
		t.Fatalf("json.Marshal(cleanCaps): %v", err)
	}
	jsonStr := string(encoded)
	for _, r := range jsonStr {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			t.Fatalf("SanitizeCapabilities JSON emitted raw unsafe rune U+%04X:\n%s", r, jsonStr)
		}
	}
	for _, want := range []string{`\\x1b[31m`, `\\u202e`, `\\r`, `\\x07`, `\\u009b31m`} {
		if !strings.Contains(jsonStr, want) {
			t.Fatalf("SanitizeCapabilities JSON missing %q:\n%s", want, jsonStr)
		}
	}
}

func TestSanitizeMultilineDisplayTextDistinguishesCRLFAndBareCR(t *testing.T) {
	crlf := SanitizeMultilineDisplayText("line1\r\nline2\n")
	lf := SanitizeMultilineDisplayText("line1\nline2\n")
	lit := SanitizeMultilineDisplayText("line1\\r\nline2\n")
	bare := SanitizeMultilineDisplayText("line1\rline2\n")

	for name, got := range map[string]string{"crlf": crlf, "lf": lf, "lit": lit, "bare": bare} {
		if strings.ContainsRune(got, '\r') {
			t.Fatalf("%s emitted raw CR: %q", name, got)
		}
	}
	if crlf == lf {
		t.Fatalf("SanitizeMultilineDisplayText mapped CRLF and LF identically: %q", crlf)
	}
	if crlf == lit {
		t.Fatalf("SanitizeMultilineDisplayText collided CRLF with literal \\r+LF: %q", crlf)
	}
	if !strings.Contains(bare, `\r`) {
		t.Fatalf("SanitizeMultilineDisplayText did not visibly escape bare CR: %q", bare)
	}
}

func TestDisplayEscapingPreservesDistinctNames(t *testing.T) {
	inputs := []string{
		"alphabeta",
		"alpha\u200dbeta",
		"alpha\u200bbeta",
		`alpha\u200dbeta`,
		"alpha\x1b[31mbeta",
		`alpha\x1b[31mbeta`,
		"alpha\u009b31mbeta",
		"alpha\u202ebeta",
		"alpha\u3164beta",
		"alpha\ufe0fbeta",
		"alpha\U000e0001beta",
		"alpha beta",
		"alpha\nbeta",
		"alpha\tbeta",
		"alpha\rbeta",
		"alpha\u00a0beta",
		`alpha\\beta`,
		`alpha\beta`,
	}
	seen := make(map[string]string, len(inputs))
	for _, in := range inputs {
		out := SanitizeDisplayText(in)
		for _, r := range out {
			if !unicode.IsPrint(r) || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Variation_Selector, r) || unicode.Is(unicode.Other_Default_Ignorable_Code_Point, r) {
				t.Fatalf("SanitizeDisplayText(%q) = %q contains raw unsafe rune U+%04X", in, out, r)
			}
		}
		if prev, dup := seen[out]; dup {
			t.Fatalf("SanitizeDisplayText collapsed distinct inputs %q and %q to %q", prev, in, out)
		}
		seen[out] = in
	}
	if got := SanitizeDisplayText("alpha\u200dbeta"); got != `alpha\u200dbeta` {
		t.Fatalf("SanitizeDisplayText(ZWJ) = %q, want %q", got, `alpha\u200dbeta`)
	}
	if got := SanitizeDisplayText("alpha\x1b[31mbeta"); got != `alpha\x1b[31mbeta` {
		t.Fatalf("SanitizeDisplayText(ESC) = %q, want %q", got, `alpha\x1b[31mbeta`)
	}
	if got := SanitizeDisplayText(`alpha\u200dbeta`); got != `alpha\\u200dbeta` {
		t.Fatalf("SanitizeDisplayText(backslash) = %q, want %q", got, `alpha\\u200dbeta`)
	}
}

func TestSafeSinglePathSegmentAndURLConstruction(t *testing.T) {
	for _, bad := range []string{"", ".", "..", "../capabilities", "a/b", `a\b`, "bad\x00seg", "bad\nseg"} {
		if isSafeSinglePathSegment(bad) {
			t.Fatalf("isSafeSinglePathSegment(%q) = true, want false", bad)
		}
	}
	for _, good := range []string{"overview", "requests", "0123456789abcdef", "topic?query=1", "topic#frag"} {
		if !isSafeSinglePathSegment(good) {
			t.Fatalf("isSafeSinglePathSegment(%q) = false, want true", good)
		}
	}

	s := &GatewaySession{
		Endpoint: EndpointConfig{
			Origin: tlsutil.CanonicalOrigin{Canonical: "https://127.0.0.1:8443"},
		},
	}
	uStr, err := s.buildPathURL(RouteDocsPrefix+"topic?wait=60#frag", nil)
	if err != nil {
		t.Fatalf("buildPathURL: %v", err)
	}
	if strings.Contains(uStr, "?wait=60") || strings.Contains(uStr, "#frag") {
		t.Fatalf("buildPathURL allowed query/fragment injection: %q", uStr)
	}
}

func TestGetRequestStatusRejectsOldAndMalformedIDs(t *testing.T) {
	called := false
	s := &GatewaySession{
		HTTPClient: &http.Client{
			Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
				called = true
				return nil, errors.New("unexpected network call")
			}),
		},
		Endpoint: EndpointConfig{
			Origin: tlsutil.CanonicalOrigin{Canonical: "https://127.0.0.1:8443"},
		},
	}
	badIDs := []string{
		"",
		strings.Repeat("a", 64),
		"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		"ABCDEFGH",
		"abc0defg",
		"abc1defg",
		"abc8defg",
		"abc9defg",
		"abcdefg",
		"abcdefghi",
		"../capabilities",
		"ab23/456",
	}
	for _, id := range badIDs {
		_, err := s.GetRequestStatus(context.Background(), id, 0)
		var apiErr *RemoteAPIError
		if !errors.As(err, &apiErr) || apiErr.Status != http.StatusNotFound || apiErr.Code != errcode.RequestNotFound {
			t.Errorf("GetRequestStatus(%q) err = %v, want 404 request_not_found", id, err)
		}
		_, err = s.WaitRequestStatus(context.Background(), id, 60)
		if !errors.As(err, &apiErr) || apiErr.Status != http.StatusNotFound || apiErr.Code != errcode.RequestNotFound {
			t.Errorf("WaitRequestStatus(%q) err = %v, want 404 request_not_found", id, err)
		}
	}
	if called {
		t.Fatal("invalid request ID triggered an HTTP request")
	}
}

func TestForwardCompatibleServerJSONDecoding(t *testing.T) {
	baseNow := time.Date(2026, 7, 1, 10, 0, 0, 0, time.UTC)
	gw := startTestGateway(t, baseNow)

	reqID := "cccccccc"
	origHandler := gw.server.Handler
	gw.server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case RouteCapabilities:
			p, apiErr := gw.svc.AuthenticateRequest(r)
			if apiErr != nil {
				w.WriteHeader(apiErr.Status)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{
				"principal_id": %q,
				"name": %q,
				"client": %q,
				"enrolled_at": %q,
				"not_before": %q,
				"not_after": %q,
				"enrollment_expires_at": %q,
				"permissions": [],
				"github_scope": "all",
				"repo_policies": [],
				"boxes": [],
				"secrets": [{"name":"s","destinations":["https://a.example"],"raw":true,"future_secret_flag":"v2"}],
				"lifetimes": {"idle":"1h","max":"365d"},
				"live_grants": [{"permission":"token:raw","target":"s","lifetime":"1h","refresh":false,"remaining_redemptions":5}],
				"future_gateway_capability": {"version": 99}
			}`, p.ID(), p.Name(), p.Client(),
				p.EnrolledAt().Format(time.RFC3339Nano),
				p.NotBefore().Format(time.RFC3339Nano),
				p.NotAfter().Format(time.RFC3339Nano),
				p.EnrolledAt().Add(30*24*time.Hour).Format(time.RFC3339Nano))
			return
		case RouteRequests:
			if _, apiErr := gw.svc.AuthenticateRequest(r); apiErr != nil {
				w.WriteHeader(apiErr.Status)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":"approved","future_submission_field":123,"pairs":[{"permission":"token:raw","target":"s","lifetime":"1h","refresh":false,"outcome":"new","grant_id":"gr_1","max_redemptions":5}]}`))
			return
		case RouteRequests + "/" + reqID:
			if _, apiErr := gw.svc.AuthenticateRequest(r); apiErr != nil {
				w.WriteHeader(apiErr.Status)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"request_id":%q,"status":"approved","created_at":%q,"expires_at":%q,"future_status_field":"ok","pairs":[]}`,
				reqID, baseNow.Format(time.RFC3339), baseNow.Add(time.Hour).Format(time.RFC3339))
			return
		}
		origHandler.ServeHTTP(w, r)
	})

	workDir := t.TempDir()
	gwDir := filepath.Join(workDir, ".bx")
	if _, err := Init(context.Background(), InitOptions{
		Cwd:    workDir,
		Getenv: gw.env(gwDir),
		Now:    gw.Now,
	}); err != nil {
		t.Fatalf("Init: %v", err)
	}
	// Duplicate Init exercises probeActiveIdentityMTLS decoding CapabilitiesResponse with unknown fields.
	if res, err := Init(context.Background(), InitOptions{
		Cwd:    workDir,
		Getenv: gw.env(gwDir),
		Now:    gw.Now,
	}); err != nil || res.Outcome != InitKept {
		t.Fatalf("duplicate Init failed to decode forward-compatible capabilities: %v", err)
	}

	sess, err := OpenGatewaySession(context.Background(), SessionOptions{
		Cwd:    workDir,
		Mode:   CallModeControl,
		Getenv: gw.envNoToken(gwDir),
		Now:    gw.Now,
	})
	if err != nil {
		t.Fatalf("OpenGatewaySession: %v", err)
	}
	defer sess.Close()

	if _, err := sess.GetCapabilities(context.Background()); err != nil {
		t.Fatalf("GetCapabilities rejected additive server fields: %v", err)
	}
	if _, err := sess.SubmitRequest(context.Background(), RequestSubmissionInput{
		Pairs: []PairInput{{Permission: "token:raw", Target: "s"}},
	}); err != nil {
		t.Fatalf("SubmitRequest rejected additive server fields: %v", err)
	}
	if _, err := sess.GetRequestStatus(context.Background(), reqID, 0); err != nil {
		t.Fatalf("GetRequestStatus rejected additive server fields: %v", err)
	}
}

func TestListAllRequestsPaginationCycleAndMaxPages(t *testing.T) {
	baseNow := time.Date(2026, 7, 1, 10, 0, 0, 0, time.UTC)
	gw := startTestGateway(t, baseNow)

	var mode string
	var limitsSeen []int
	var mu sync.Mutex

	items := []RequestView{
		{
			RequestID:      "aaaaaaaa",
			Status:         RequestStatePending,
			CreatedAt:      baseNow,
			ExpiresAt:      baseNow.Add(time.Hour),
			TerminalReason: strings.Repeat("x", 300),
		},
		{
			RequestID:      "bbbbbbbb",
			Status:         RequestStateApproved,
			CreatedAt:      baseNow,
			ExpiresAt:      baseNow.Add(time.Hour),
			TerminalReason: strings.Repeat("y", 300),
		},
		{
			RequestID:      "cccccccc",
			Status:         RequestStateDeclined,
			CreatedAt:      baseNow,
			ExpiresAt:      baseNow.Add(time.Hour),
			TerminalReason: strings.Repeat("z", 300),
		},
	}

	origHandler := gw.server.Handler
	gw.server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == RouteRequests && r.Method == http.MethodGet {
			if _, apiErr := gw.svc.AuthenticateRequest(r); apiErr != nil {
				w.WriteHeader(apiErr.Status)
				return
			}
			lim, _ := strconv.Atoi(r.URL.Query().Get("limit"))
			cur := r.URL.Query().Get("cursor")
			mu.Lock()
			m := mode
			limitsSeen = append(limitsSeen, lim)
			mu.Unlock()

			w.Header().Set("Content-Type", "application/json")
			switch m {
			case "paged":
				idx := 0
				if cur != "" {
					idx, _ = strconv.Atoi(cur)
				}
				end := min(idx+lim, len(items))
				next := ""
				if end < len(items) {
					next = strconv.Itoa(end)
				}
				_ = json.NewEncoder(w).Encode(RequestPage{Requests: items[idx:end], NextCursor: next})
			case "cycle":
				// 2-step cycle: "" -> "c1" -> "c2" -> "c1"
				next := "c1"
				if cur == "c1" {
					next = "c2"
				}
				_ = json.NewEncoder(w).Encode(RequestPage{Requests: items[:1], NextCursor: next})
			case "infinite":
				idx, _ := strconv.Atoi(cur)
				_ = json.NewEncoder(w).Encode(RequestPage{Requests: items[:1], NextCursor: strconv.Itoa(idx + 1)})
			}
			return
		}
		origHandler.ServeHTTP(w, r)
	})

	workDir := t.TempDir()
	gwDir := filepath.Join(workDir, ".bx")
	if _, err := Init(context.Background(), InitOptions{
		Cwd:    workDir,
		Getenv: gw.env(gwDir),
		Now:    gw.Now,
	}); err != nil {
		t.Fatalf("Init: %v", err)
	}
	sess, err := OpenGatewaySession(context.Background(), SessionOptions{
		Cwd:    workDir,
		Mode:   CallModeControl,
		Getenv: gw.envNoToken(gwDir),
		Now:    gw.Now,
	})
	if err != nil {
		t.Fatalf("OpenGatewaySession: %v", err)
	}
	defer sess.Close()

	// 1. Multi-page pagination via ListRequests collects all items in order.
	mu.Lock()
	mode = "paged"
	limitsSeen = nil
	mu.Unlock()
	got, err := sess.listAllRequestsWithMaxPages(context.Background(), 2, 10)
	if err != nil {
		t.Fatalf("listAllRequestsWithMaxPages: %v", err)
	}
	if len(got) != 3 || got[0].RequestID != items[0].RequestID || got[2].RequestID != items[2].RequestID {
		t.Fatalf("unexpected paged items: %+v", got)
	}
	mu.Lock()
	gotLimits := append([]int(nil), limitsSeen...)
	mu.Unlock()
	if len(gotLimits) != 2 || gotLimits[0] != 2 || gotLimits[1] != 2 {
		t.Fatalf("expected two 2-item page requests, got limits=%v", gotLimits)
	}

	// 2. Non-adjacent cursor cycle (c1 -> c2 -> c1) is detected.
	mu.Lock()
	mode = "cycle"
	mu.Unlock()
	if _, err := sess.ListAllRequests(context.Background()); err == nil || !strings.Contains(err.Error(), "repeating pagination cursor") {
		t.Fatalf("expected cursor cycle error, got %v", err)
	}

	// 3. Page-limit exhaustion with outstanding cursor returns explicit error.
	mu.Lock()
	mode = "infinite"
	mu.Unlock()
	if _, err := sess.listAllRequestsWithMaxPages(context.Background(), 2, 4); err == nil || !strings.Contains(err.Error(), "exceeded maximum page limit") {
		t.Fatalf("expected page limit error, got %v", err)
	}
}

func TestWaitRequestStatusRapidPendingBackoff409AndRetryAfter(t *testing.T) {
	baseNow := time.Date(2026, 7, 1, 10, 0, 0, 0, time.UTC)
	gw := startTestGateway(t, baseNow)

	reqID := "aaaaaaaa"
	var mode atomic.Value
	mode.Store("sequence")
	var pollCalls atomic.Int32
	const blockID = "bbbbbbbb"
	entered := make(chan struct{})

	origHandler := gw.server.Handler
	gw.server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == RouteRequests+"/"+blockID {
			close(entered)
			<-r.Context().Done()
			return
		}
		if r.URL.Path == RouteRequests+"/"+reqID {
			if _, apiErr := gw.svc.AuthenticateRequest(r); apiErr != nil {
				w.WriteHeader(apiErr.Status)
				return
			}
			n := pollCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			switch mode.Load().(string) {
			case "sequence":
				switch n {
				case 1:
					w.WriteHeader(http.StatusConflict)
					_, _ = w.Write([]byte(`{"error":{"code":"access_changed","message":"reloaded"}}`))
				case 2:
					w.Header().Set("Retry-After", "1")
					w.WriteHeader(http.StatusTooManyRequests)
					_, _ = w.Write([]byte(`{"error":{"code":"limit_reached","message":"two polls active"}}`))
				case 3, 4:
					w.WriteHeader(http.StatusOK)
					_ = json.NewEncoder(w).Encode(RequestView{
						RequestID: reqID,
						Status:    RequestStatePending,
						CreatedAt: baseNow,
						ExpiresAt: baseNow.Add(10 * time.Minute),
						Pairs:     []RequestPairResult{{Permission: "sign:commit", Lifetime: "default", Outcome: "new"}},
					})
				default:
					w.WriteHeader(http.StatusOK)
					term := baseNow.Add(2 * time.Second)
					_ = json.NewEncoder(w).Encode(RequestView{
						RequestID:  reqID,
						Status:     RequestStateApproved,
						CreatedAt:  baseNow,
						ExpiresAt:  baseNow.Add(10 * time.Minute),
						TerminalAt: &term,
						Pairs:      []RequestPairResult{{Permission: "sign:commit", Lifetime: "default", Outcome: "new", GrantID: "gr_" + strings.Repeat("a", 64)}},
					})
				}
			case "rapid_spin":
				w.WriteHeader(http.StatusOK)
				_ = json.NewEncoder(w).Encode(RequestView{
					RequestID: reqID,
					Status:    RequestStatePending,
					CreatedAt: baseNow,
					ExpiresAt: baseNow.Add(10 * time.Minute),
				})
			case "retry_after_large":
				w.Header().Set("Retry-After", "120")
				w.WriteHeader(http.StatusTooManyRequests)
				_, _ = w.Write([]byte(`{"error":{"code":"rate_limited","message":"slow down"}}`))
			case "retry_after_overflow":
				w.Header().Set("Retry-After", "999999999999999999999999999")
				w.WriteHeader(http.StatusTooManyRequests)
				_, _ = w.Write([]byte(`{"error":{"code":"rate_limited","message":"huge"}}`))
			}
			return
		}
		origHandler.ServeHTTP(w, r)
	})

	workDir := t.TempDir()
	gwDir := filepath.Join(workDir, ".bx")
	if _, err := Init(context.Background(), InitOptions{
		Cwd:    workDir,
		Getenv: gw.env(gwDir),
		Now:    gw.Now,
	}); err != nil {
		t.Fatalf("Init: %v", err)
	}
	sess, err := OpenGatewaySession(context.Background(), SessionOptions{
		Cwd:    workDir,
		Mode:   CallModeControl,
		Getenv: gw.envNoToken(gwDir),
		Now:    gw.Now,
	})
	if err != nil {
		t.Fatalf("OpenGatewaySession: %v", err)
	}
	defer sess.Close()

	// 1. Sequence: 409 backoff (50ms) + 429 Retry-After=1 (1s) + two immediate
	// 200 pending responses (50ms + 100ms minimum delay) -> 200 approved.
	fastPolicy := waitBackoffPolicy{
		minPollInterval:      5 * time.Second,
		rapidInitBackoff:     50 * time.Millisecond,
		maxRapidPollBackoff:  200 * time.Millisecond,
		maxRapidPendingPolls: 5,
		conflictInitBackoff:  50 * time.Millisecond,
		conflictMaxBackoff:   200 * time.Millisecond,
		rateLimitInitBackoff: 50 * time.Millisecond,
		rateLimitMaxBackoff:  200 * time.Millisecond,
		maxRateLimitBudget:   5 * time.Second,
	}
	start := time.Now()
	view, err := sess.waitRequestStatusWithPolicy(context.Background(), reqID, 60, fastPolicy)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("WaitRequestStatus: %v", err)
	}
	if view.Status != RequestStateApproved || pollCalls.Load() != 5 {
		t.Fatalf("status=%s pollCalls=%d, want approved after 5 calls", view.Status, pollCalls.Load())
	}
	// Must have slept 50ms (409) + 1000ms (Retry-After: 1) + 50ms + 100ms (two immediate pending).
	if elapsed < 1150*time.Millisecond {
		t.Fatalf("WaitRequestStatus did not enforce backoff delays: elapsed=%s", elapsed)
	}

	// 2. Rapid immediate 200 pending stops after maxRapidPendingPolls instead of spinning forever.
	pollCalls.Store(0)
	mode.Store("rapid_spin")
	tinyPolicy := fastPolicy
	tinyPolicy.rapidInitBackoff = 10 * time.Millisecond
	tinyPolicy.maxRapidPollBackoff = 20 * time.Millisecond
	tinyPolicy.maxRapidPendingPolls = 3
	if _, err := sess.waitRequestStatusWithPolicy(context.Background(), reqID, 60, tinyPolicy); err == nil || !strings.Contains(err.Error(), "too many immediate pending") {
		t.Fatalf("expected rapid pending cap error, got %v", err)
	}
	if pollCalls.Load() != 4 {
		t.Fatalf("rapid_spin pollCalls = %d, want 4 (3 retries + abort)", pollCalls.Load())
	}

	// 3. Retry-After > MaxWaitPollSeconds (120s > 60s) returns immediately without early retry.
	pollCalls.Store(0)
	mode.Store("retry_after_large")
	_, err = sess.WaitRequestStatus(context.Background(), reqID, 60)
	var apiErr *RemoteAPIError
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusTooManyRequests || apiErr.RetryAfter != 120 || pollCalls.Load() != 1 {
		t.Fatalf("expected immediate 429 RetryAfter=120 after 1 call, got err=%v calls=%d", err, pollCalls.Load())
	}

	// 4. Huge Retry-After (integer overflow guard) clamps safely and returns immediately on call 1.
	pollCalls.Store(0)
	mode.Store("retry_after_overflow")
	_, err = sess.WaitRequestStatus(context.Background(), reqID, 60)
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusTooManyRequests || apiErr.RetryAfter != maxParsedRetryAfterSeconds || pollCalls.Load() != 1 {
		t.Fatalf("expected clamped RetryAfter=%d after 1 call, got err=%v (%+v) calls=%d", maxParsedRetryAfterSeconds, err, apiErr, pollCalls.Load())
	}

	// 5. Context cancellation interrupts an active long-poll immediately.
	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		_, wErr := sess.WaitRequestStatus(ctx, blockID, 60)
		errCh <- wErr
	}()
	<-entered
	cancel()
	if wErr := <-errCh; !errors.Is(wErr, context.Canceled) {
		t.Fatalf("expected context.Canceled on interrupt, got %v", wErr)
	}
}

type realAPITestServer struct {
	t           *testing.T
	origin      string
	pinFile     string
	token       string
	approver    string
	nsDir       string
	namespaceID string

	mu   sync.Mutex
	now  time.Time
	ca   *agentpki.CA
	mgr  *credservice.Manager
	reqs atomic.Int64

	waitHookMu sync.Mutex
	waitHooks  map[string]func()
}

func testEd25519KeyPEM(t *testing.T) string {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(block))
}

func startRealAPITestServer(t *testing.T, baseNow time.Time) *realAPITestServer {
	t.Helper()
	return startRealAPITestServerWith(t, baseNow, nil)
}

// startRealAPITestServerWith is startRealAPITestServer with policy changed
// by configure (when not nil) before Baxter starts.
func startRealAPITestServerWith(t *testing.T, baseNow time.Time, configure func(*config.Config)) *realAPITestServer {
	t.Helper()

	dir := t.TempDir()
	nsDir := filepath.Join(dir, "namestore")
	if err := os.Mkdir(nsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	rep, err := namestore.Init(nsDir)
	if err != nil {
		t.Fatalf("namestore.Init: %v", err)
	}
	ca, err := agentpki.GenerateCA("real-api-test CA", baseNow, 365*24*time.Hour)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}

	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	srvTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(101),
		Subject:               pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:             baseNow.Add(-24 * time.Hour),
		NotAfter:              baseNow.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, srvTmpl, srvKey.Public(), srvKey)
	if err != nil {
		t.Fatal(err)
	}
	pinFile := filepath.Join(dir, "server-pin.pem")
	if err := os.WriteFile(pinFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srvDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	srvTLSCert := tls.Certificate{
		Certificate: [][]byte{srvDER},
		PrivateKey:  srvKey,
	}

	rawLn := quictest.Listen(t)
	origin := "https://" + rawLn.LocalAddr().String()
	token := "gwc_real_api_bootstrap_secret_0123456789______A"
	approver := "alice"

	rt := &realAPITestServer{
		t:           t,
		origin:      origin,
		pinFile:     pinFile,
		token:       token,
		approver:    approver,
		nsDir:       nsDir,
		namespaceID: rep.NamespaceID,
		now:         baseNow,
		ca:          ca,
		waitHooks:   make(map[string]func()),
	}

	cfg := &config.Config{
		Instance: "test-gw",
		StatusPage: config.StatusPageConfig{
			Addr:    "127.0.0.1:8444",
			Cert:    "/tmp/status.crt",
			Key:     "/tmp/status.key",
			BaseURL: "https://ui.example.internal",
		},
		Agent: config.AgentConfig{
			HTTPSOrigin: origin,
			SSHHost:     "ssh.example.internal",
			SSHPort:     2222,
		},
		IDP: config.IDPConfig{
			Issuer:   "https://idp.example.com",
			ClientID: "gateway-test",
		},
		Lifetimes: config.LifetimesConfig{
			LifetimeBounds: config.LifetimeBounds{Idle: new(config.Lifetime(time.Hour))},
		},
		GitHub: githubpolicy.GitHubConfig{
			Identity: githubpolicy.GitIdentity{
				Name:  "Baxter Signer",
				Email: "signer@example.com",
			},
			Repos: map[string]githubpolicy.RepoPolicy{
				"example/auto-repo": {AllowedBases: []string{"main"}},
			},
		},
		SSH: sshpolicy.SSHConfig{
			CAKey: secret.New(testEd25519KeyPEM(t)),
		},
		Signing: sshpolicy.SigningConfig{
			Key: secret.New(testEd25519KeyPEM(t)),
		},
		Boxes: map[string]sshpolicy.BoxConfig{
			"box1": {
				Host:     "box1.internal:22",
				HostKey:  "ssh-ed25519 AAAA",
				Accounts: map[string]sshpolicy.BoxAccountConfig{"agent": {Key: secret.New("k")}},
			},
		},
		AWS: aws.Config{
			Templates: map[string]aws.Template{
				"ip-role": {
					SourceIPs:      []string{"93.184.216.0/24"},
					AllowedRegions: []string{"us-east-1"},
				},
			},
		},
		Secrets: map[string]secretpolicy.SecretConfig{
			"api-token": {
				Value:        secret.New("super-secret-upstream-api-value"),
				Destinations: []string{"https://api.example.com"},
				Inject:       secretpolicy.InjectConfig{Header: "Authorization: Bearer {}"},
			},
		},
		Hetzner: hetznerpolicy.HetznerConfig{
			Projects: map[string]hetznerpolicy.HetznerProjectConfig{
				"staging": {Token: secret.New("hetzner-secret-tok"), ScopeLabelKeys: []string{"env"}},
			},
		},
		CredentialGroups: map[string][]string{
			"auto-read":   {"github:contents:read example/auto-repo", "github:contents:read example/missing", "github:contents:write example/auto-repo@*"},
			"auto-aws":    {"aws:assume ip-role"},
			"auto-hcloud": {"hcloud:write staging*", "hcloud:dangerous staging*"},
			"manual-gh":   {"github:contents:write example/*@*", "github:contents:read example/manual-repo", "sign:commit"},
		},
		Access: map[string]*config.AccessEntry{
			config.BuiltinPermSessions: {Principals: []string{"user:" + approver}},
			config.BuiltinPermRevoke:   {Principals: []string{"user:" + approver}},
			"auto-read":                {None: true},
			"auto-aws":                 {None: true},
			"auto-hcloud":              {None: true},
			"manual-gh":                {Principals: []string{"user:" + approver}},
		},
		Clients: map[string]config.ClientConfig{
			"dev-client": {
				TokenHash: config.HashClientToken(token),
			},
		},
		AgentIdentity: &config.AgentIdentityConfig{
			NameStateDir:    nsDir,
			NamespaceID:     rep.NamespaceID,
			CACert:          string(ca.CertPEM),
			CAKey:           string(ca.KeyPEM),
			CertLifetime:    config.Duration(7 * 24 * time.Hour),
			MaxIdentityAge:  config.Duration(30 * 24 * time.Hour),
			EnrollRateLimit: 100,
		},
	}

	if configure != nil {
		configure(cfg)
	}
	mgr, err := credservice.NewUnlocked(
		cfg,
		auditlog.New(io.Discard, 50),
		credservice.WithClock(rt.Now),
		credservice.WithGitHubRepoResolver(func(_ context.Context, slug string) (int64, error) {
			switch strings.ToLower(slug) {
			case "example/auto-repo":
				return 1001, nil
			case "example/manual-repo":
				return 1002, nil
			case "example/test-repo":
				return 1003, nil
			case "example/missing":
				return 0, githubpolicy.ErrRepoNotFound
			default:
				return 0, errors.New("upstream error with gwc_secret_in_upstream_err")
			}
		}),
	)
	if err != nil {
		_ = rawLn.Close()
		t.Fatalf("credservice.NewUnlocked: %v", err)
	}
	rt.mgr = mgr

	agentOpts := mgr.AgentTLSOptions()
	agentOpts.Time = rt.Now
	tlsCfg, err := tlsutil.AgentServerConfig(srvTLSCert, agentOpts)
	if err != nil {
		_ = rawLn.Close()
		_ = mgr.Close()
		t.Fatalf("AgentServerConfig: %v", err)
	}

	baseHandler := mgr.AgentHandler()
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rt.reqs.Add(1)
		if reqID, ok := strings.CutPrefix(r.URL.Path, RouteRequests+"/"); ok && r.URL.Query().Get("wait") != "" {
			rt.waitHookMu.Lock()
			fn := rt.waitHooks[reqID]
			delete(rt.waitHooks, reqID)
			rt.waitHookMu.Unlock()
			if fn != nil {
				go fn()
			}
		}
		baseHandler.ServeHTTP(w, r)
	})
	t.Cleanup(func() { _ = mgr.Close() })
	quictest.Serve(t, rawLn, tlsCfg, handler, nil)
	return rt
}

func (rt *realAPITestServer) onFirstWait(reqID string, fn func()) {
	rt.waitHookMu.Lock()
	rt.waitHooks[reqID] = fn
	rt.waitHookMu.Unlock()
}

func (rt *realAPITestServer) Now() time.Time {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	return rt.now
}

func (rt *realAPITestServer) env(gwDir string) GetenvFunc {
	return makeMapGetenv(map[string]string{
		EnvOrigin:      rt.origin,
		EnvServerCert:  rt.pinFile,
		EnvClientToken: rt.token,
		EnvDir:         gwDir,
	})
}

func (rt *realAPITestServer) envNoToken(gwDir string) GetenvFunc {
	return makeMapGetenv(map[string]string{
		EnvOrigin:     rt.origin,
		EnvServerCert: rt.pinFile,
		EnvDir:        gwDir,
	})
}

func TestE2ERealRequestAPIAutoPendingRejectReleaseAndWait(t *testing.T) {
	baseNow := time.Date(2026, 7, 1, 10, 0, 0, 0, time.UTC)
	rt := startRealAPITestServer(t, baseNow)

	workDir := t.TempDir()
	gwDir := filepath.Join(workDir, ".bx")

	// 1. Enroll workspace and verify duplicate Init probes GET /gw/v1/capabilities
	// on the real credservice.AgentHandler() and refuses replacement.
	initRes, err := Init(context.Background(), InitOptions{
		Cwd:    workDir,
		Getenv: rt.env(gwDir),
		Now:    rt.Now,
	})
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	if res, err := Init(context.Background(), InitOptions{
		Cwd:    workDir,
		Getenv: rt.env(gwDir),
		Now:    rt.Now,
	}); err != nil || res.Outcome != InitKept {
		t.Fatalf("expected duplicate Init to refuse via real GET /gw/v1/capabilities, got %v", err)
	}

	var warnBuf bytes.Buffer
	sess, err := OpenGatewaySession(context.Background(), SessionOptions{
		Cwd:      workDir,
		Mode:     CallModeControl,
		Getenv:   rt.envNoToken(gwDir),
		Now:      rt.Now,
		Warnings: &warnBuf,
	})
	if err != nil {
		t.Fatalf("OpenGatewaySession: %v", err)
	}
	defer sess.Close()

	// 2. Capabilities & Docs against real credservice.AgentHandler().
	caps, err := sess.GetCapabilities(context.Background())
	if err != nil {
		t.Fatalf("GetCapabilities: %v", err)
	}
	if caps.PrincipalID != initRes.PrincipalID || caps.Name != initRes.Name || caps.Client != "dev-client" {
		t.Fatalf("unexpected capabilities identity: %+v", caps)
	}
	if caps.CommitIdentity == nil || caps.SigningPublicKey == "" || len(caps.Permissions) == 0 {
		t.Fatalf("expected populated signing and permission catalog: %+v", caps)
	}
	for _, topic := range []string{"", "overview", "enrollment", "requests"} {
		doc, err := sess.GetDocs(context.Background(), topic)
		if err != nil {
			t.Fatalf("GetDocs(%q): %v", topic, err)
		}
		if !strings.HasPrefix(doc, "# ") {
			t.Fatalf("GetDocs(%q) unexpected markdown: %q", topic, doc)
		}
	}
	for _, badTopic := range []string{"unknown-topic", "../enroll", ".."} {
		_, err := sess.GetDocs(context.Background(), badTopic)
		var apiErr *RemoteAPIError
		if !errors.As(err, &apiErr) || apiErr.Status != http.StatusNotFound || apiErr.Code != errcode.TopicNotFound {
			t.Fatalf("GetDocs(%q) err = %v, want 404 topic_not_found", badTopic, err)
		}
	}

	// 3. SubmitRequestRaw reaches the server's strict JSON v2 decoder unchanged:
	// duplicate keys and mis-cased keys are rejected with 400 invalid_json and
	// create zero grants.
	for _, badRaw := range []string{
		`{"pairs":[{"permission":"github:contents:read","target":"example/auto-repo","lifetime":"1h","lifetime":"2h"}]}`,
		`{"Pairs":[{"permission":"github:contents:read","target":"example/auto-repo"}]}`,
	} {
		_, rawErr := sess.SubmitRequestRaw(context.Background(), []byte(badRaw))
		var apiErr *RemoteAPIError
		if !errors.As(rawErr, &apiErr) || apiErr.Status != http.StatusBadRequest || apiErr.Code != errcode.InvalidJSON {
			t.Fatalf("SubmitRequestRaw(%s) err = %v, want 400 invalid_json", badRaw, rawErr)
		}
	}

	// 4. Rejection: mixed valid auto pair + invalid pairs + unapprovable pair
	// commits nothing and returns structured PairIssues without echoing secrets.
	_, err = sess.SubmitRequest(context.Background(), RequestSubmissionInput{
		Pairs: []PairInput{
			{Permission: "github:contents:read", Target: "example/auto-repo"},
			{Permission: "gwc_pasted_secret_9999", Target: "foo"},
			{Permission: "github:contents:read", Target: "example/auto-repo", Lifetime: "0s"},
			{Permission: "token:use", Target: "api-token@https://api.example.com"},
		},
	})
	var rejErr *RemoteAPIError
	if !errors.As(err, &rejErr) || rejErr.Status != http.StatusBadRequest || len(rejErr.Pairs) != 3 {
		t.Fatalf("expected 400 with 3 PairIssues, got %v (%+v)", err, rejErr)
	}
	for _, issue := range rejErr.Pairs {
		if issue.Message == "" || issue.Suggestion == "" || issue.Usage == "" {
			t.Fatalf("incomplete PairIssue: %+v", issue)
		}
		if strings.Contains(issue.Message, "gwc_pasted_secret_9999") || strings.Contains(issue.Suggestion, "gwc_pasted_secret_9999") {
			t.Fatalf("PairIssue echoed pasted secret: %+v", issue)
		}
	}
	capsAfterRej, err := sess.GetCapabilities(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(capsAfterRej.LiveGrants) != 0 {
		t.Fatalf("rejected batch created live grants: %+v", capsAfterRej.LiveGrants)
	}

	// 5. Auto-approved new -> held -> extension -> AWS source_ip -> release.
	falseVal := false
	subNew, err := sess.SubmitRequest(context.Background(), RequestSubmissionInput{
		Pairs: []PairInput{
			{Permission: "github:contents:write", Target: "example/auto-repo@*", Lifetime: "1h", Refresh: &falseVal},
			{Permission: "aws:assume", Target: "ip-role", SourceIP: "93.184.216.34", Lifetime: "1h", Refresh: &falseVal},
		},
	})
	if err != nil {
		t.Fatalf("SubmitRequest auto: %v", err)
	}
	if subNew.Status != RequestStateApproved || subNew.ApprovalURL != "" || len(subNew.Pairs) != 2 {
		t.Fatalf("unexpected auto submission: %+v", subNew)
	}
	if subNew.Pairs[0].Outcome != "new" || subNew.Pairs[1].Outcome != "new" || subNew.Pairs[0].GrantID == "" {
		t.Fatalf("expected new outcomes with grant IDs: %+v", subNew.Pairs)
	}

	subHeld, err := sess.SubmitRequest(context.Background(), RequestSubmissionInput{
		Pairs: []PairInput{
			{Permission: "github:contents:write", Target: "example/auto-repo@topic", Lifetime: "30m", Refresh: &falseVal},
		},
	})
	if err != nil {
		t.Fatalf("SubmitRequest held: %v", err)
	}
	if subHeld.Pairs[0].Outcome != "held" || subHeld.Pairs[0].GrantID != subNew.Pairs[0].GrantID {
		t.Fatalf("expected held outcome reusing grant %s, got %+v", subNew.Pairs[0].GrantID, subHeld.Pairs[0])
	}

	subExt, err := sess.SubmitRequest(context.Background(), RequestSubmissionInput{
		Pairs: []PairInput{
			{Permission: "github:contents:write", Target: "example/auto-repo@topic", Lifetime: "2h", Refresh: &falseVal},
		},
	})
	if err != nil {
		t.Fatalf("SubmitRequest extension: %v", err)
	}
	if subExt.Pairs[0].Outcome != "extension" || subExt.Pairs[0].GrantID == subNew.Pairs[0].GrantID {
		t.Fatalf("expected extension with distinct grant ID, got %+v", subExt.Pairs[0])
	}

	relBranch, err := sess.Release(context.Background(), ReleaseInput{
		Pairs: []ReleasePair{{Permission: "github:contents:write", Target: "example/auto-repo@topic"}},
	})
	if err != nil {
		t.Fatalf("Release branch pair: %v", err)
	}
	if len(relBranch.ReleasedGrantIDs) != 1 || relBranch.ReleasedGrantIDs[0] != subExt.Pairs[0].GrantID ||
		len(relBranch.Remaining) != 1 || relBranch.Remaining[0].GrantID != subNew.Pairs[0].GrantID {
		t.Fatalf("unexpected branch release result: %+v", relBranch)
	}

	// 6. Pending manual requests submitted through the real POST /gw/v1/requests
	// route on mgr.AgentHandler(): append to single pending request, long-poll
	// approve, decline, paginate across pending and terminal requests, and cancel
	// via ClearPending and Release with deterministic ?wait= synchronization.
	pending1, err := sess.SubmitRequest(context.Background(), RequestSubmissionInput{
		Pairs: []PairInput{{Permission: "github:contents:write", Target: "example/test-repo"}},
	})
	if err != nil || pending1.Status != RequestStatePending || pending1.RequestID == "" || pending1.ApprovalURL == "" {
		t.Fatalf("SubmitRequest pending1: %+v, err=%v", pending1, err)
	}
	// Appending another manual pair creates its own record linked to the single pending request's approval URL.
	appended1, err := sess.SubmitRequest(context.Background(), RequestSubmissionInput{
		Pairs: []PairInput{{Permission: "github:contents:read", Target: "example/manual-repo"}},
	})
	if err != nil || appended1.RequestID == "" || appended1.RequestID == pending1.RequestID || appended1.ApprovalURL != pending1.ApprovalURL || len(appended1.Pairs) != 1 {
		t.Fatalf("SubmitRequest append to pending1: %+v, err=%v", appended1, err)
	}

	// Deterministic approve triggered once server receives ?wait= for appended1.
	approveDone := make(chan error, 1)
	rt.onFirstWait(appended1.RequestID, func() {
		view, vErr := rt.mgr.ReviewRequest(context.Background(), pending1.RequestID, rt.approver, nil)
		if vErr != nil {
			approveDone <- vErr
			return
		}
		_, aErr := rt.mgr.ApproveRequest(credservice.WithRequestNonce(credservice.WithApprovalTerms(context.Background(), view.Terms), view.RequestNonce), pending1.RequestID, rt.approver, nil)
		approveDone <- aErr
	})
	waited1, err := sess.WaitRequestStatus(context.Background(), appended1.RequestID, 60)
	if err != nil {
		t.Fatalf("WaitRequestStatus approve: %v", err)
	}
	if aErr := <-approveDone; aErr != nil {
		t.Fatalf("ApproveRequest: %v", aErr)
	}
	if waited1.Status != RequestStateApproved || len(waited1.Pairs) != 1 || waited1.Pairs[0].GrantID == "" {
		t.Fatalf("expected approved status with grant ID, got %+v", waited1)
	}
	firstView, err := sess.GetRequestStatus(context.Background(), pending1.RequestID, 0)
	if err != nil || firstView.Status != RequestStateApproved || len(firstView.Pairs) != 1 || firstView.Pairs[0].GrantID == "" {
		t.Fatalf("expected first record approved with grant ID, got %+v, err=%v", firstView, err)
	}

	// After approval, the next submission starts a new pending request with a new ID.
	pending2, err := sess.SubmitRequest(context.Background(), RequestSubmissionInput{
		Pairs: []PairInput{{Permission: "sign:commit"}},
	})
	if err != nil || pending2.Status != RequestStatePending || pending2.RequestID == pending1.RequestID {
		t.Fatalf("SubmitRequest pending2: %+v, err=%v", pending2, err)
	}

	// Deterministic decline triggered once server receives ?wait= for pending2.
	declineDone := make(chan error, 1)
	rt.onFirstWait(pending2.RequestID, func() {
		view, vErr := rt.mgr.ReviewRequest(context.Background(), pending2.RequestID, rt.approver, nil)
		if vErr != nil {
			declineDone <- vErr
			return
		}
		declineDone <- rt.mgr.DeclineRequest(credservice.WithRequestNonce(context.Background(), view.RequestNonce), pending2.RequestID, rt.approver, nil)
	})
	waited2, err := sess.WaitRequestStatus(context.Background(), pending2.RequestID, 60)
	if err != nil {
		t.Fatalf("WaitRequestStatus decline: %v", err)
	}
	if dErr := <-declineDone; dErr != nil {
		t.Fatalf("DeclineRequest: %v", dErr)
	}
	if waited2.Status != RequestStateDeclined || waited2.TerminalReason != "request_declined" {
		t.Fatalf("expected declined status, got %+v", waited2)
	}

	// After decline, the next submission starts a third pending request.
	pending3, err := sess.SubmitRequest(context.Background(), RequestSubmissionInput{
		Pairs: []PairInput{{Permission: "github:contents:write", Target: "example/manual-repo"}},
	})
	if err != nil || pending3.Status != RequestStatePending || pending3.RequestID == pending2.RequestID {
		t.Fatalf("SubmitRequest pending3: %+v, err=%v", pending3, err)
	}

	allReqs, err := sess.ListAllRequests(context.Background())
	if err != nil {
		t.Fatalf("ListAllRequests: %v", err)
	}
	if len(allReqs) != 7 || allReqs[0].RequestID != pending3.RequestID || allReqs[1].RequestID != pending2.RequestID || allReqs[2].RequestID != appended1.RequestID || allReqs[3].RequestID != pending1.RequestID {
		t.Fatalf("allReqs = %d entries (%+v), want 7 newest-first", len(allReqs), allReqs)
	}

	p1, err := sess.ListRequests(context.Background(), 1, "")
	if err != nil || len(p1.Requests) != 1 || p1.NextCursor == "" {
		t.Fatalf("page 1: %+v, err=%v", p1, err)
	}
	p2, err := sess.ListRequests(context.Background(), 1, p1.NextCursor)
	if err != nil || len(p2.Requests) != 1 || p2.Requests[0].RequestID == p1.Requests[0].RequestID {
		t.Fatalf("page 2: %+v, err=%v", p2, err)
	}

	// Deterministic clear cancellation once server receives ?wait= for pending3.
	waitEntered := make(chan struct{})
	rt.onFirstWait(pending3.RequestID, func() {
		close(waitEntered)
	})
	waitCh := make(chan RequestView, 1)
	waitErrCh := make(chan error, 1)
	go func() {
		v, wErr := sess.WaitRequestStatus(context.Background(), pending3.RequestID, 60)
		if wErr != nil {
			waitErrCh <- wErr
			return
		}
		waitCh <- v
	}()
	<-waitEntered
	cleared, err := sess.ClearPending(context.Background())
	if err != nil {
		t.Fatalf("ClearPending: %v", err)
	}
	if len(cleared.CanceledRequestIDs) != 1 || cleared.CanceledRequestIDs[0] != pending3.RequestID {
		t.Fatalf("expected pending3 canceled by ClearPending, got %+v", cleared)
	}
	select {
	case wErr := <-waitErrCh:
		t.Fatalf("WaitRequestStatus on clear failed: %v", wErr)
	case waited3 := <-waitCh:
		if waited3.Status != RequestStateCanceled || waited3.TerminalReason != "cleared_by_identity" {
			t.Fatalf("expected canceled status, got %+v", waited3)
		}
	}

	// Release --all clears all remaining live grants.
	relAll, err := sess.Release(context.Background(), ReleaseInput{All: true})
	if err != nil {
		t.Fatalf("Release all: %v", err)
	}
	if len(relAll.ReleasedGrantIDs) != 4 || len(relAll.Remaining) != 0 {
		t.Fatalf("expected 4 grants released (auto-repo, ip-role, approved test-repo, approved manual-repo), got %+v", relAll)
	}
}

func TestSubmitRequestAndReleaseRejectInvalidUTF8Target(t *testing.T) {
	baseNow := time.Date(2026, 7, 1, 10, 0, 0, 0, time.UTC)
	rt := startRealAPITestServer(t, baseNow)

	workDir := t.TempDir()
	gwDir := filepath.Join(workDir, ".bx")
	if _, err := Init(context.Background(), InitOptions{
		Cwd:    workDir,
		Getenv: rt.env(gwDir),
		Now:    rt.Now,
	}); err != nil {
		t.Fatalf("Init: %v", err)
	}
	sess, err := OpenGatewaySession(context.Background(), SessionOptions{
		Cwd:    workDir,
		Mode:   CallModeControl,
		Getenv: rt.envNoToken(gwDir),
		Now:    rt.Now,
	})
	if err != nil {
		t.Fatalf("OpenGatewaySession: %v", err)
	}
	defer sess.Close()

	// Create a live grant whose branch name legitimately ends with U+FFFD.
	fffdTarget := "example/auto-repo@work-\ufffd"
	badTarget := "example/auto-repo@work-\xff"
	sub, err := sess.SubmitRequest(context.Background(), RequestSubmissionInput{
		Pairs: []PairInput{{Permission: "github:contents:write", Target: fffdTarget, Lifetime: "default"}},
	})
	if err != nil || sub.Status != RequestStateApproved || len(sub.Pairs) != 1 {
		t.Fatalf("SubmitRequest(U+FFFD target) = (%+v, %v), want approved", sub, err)
	}
	grantID := sub.Pairs[0].GrantID

	beforeReqs := rt.reqs.Load()

	// SubmitRequest with raw 0xff must fail locally with typed ErrInvalidUTF8.
	if _, err := sess.SubmitRequest(context.Background(), RequestSubmissionInput{
		Pairs: []PairInput{{Permission: "github:contents:write", Target: badTarget}},
	}); !errors.Is(err, ErrInvalidUTF8) || errors.Is(err, ErrInvalidJSON) {
		t.Fatalf("SubmitRequest(0xff target) err = %v, want ErrInvalidUTF8 only", err)
	}

	// Release with raw 0xff must fail locally and MUST NOT revoke the U+FFFD grant.
	if _, err := sess.Release(context.Background(), ReleaseInput{
		Pairs: []ReleasePair{{Permission: "github:contents:write", Target: badTarget}},
	}); !errors.Is(err, ErrInvalidUTF8) || errors.Is(err, ErrInvalidJSON) {
		t.Fatalf("Release(0xff target) err = %v, want ErrInvalidUTF8 only", err)
	}

	if gotReqs := rt.reqs.Load(); gotReqs != beforeReqs {
		t.Fatalf("expected 0 HTTP requests for invalid UTF-8 targets, got %d", gotReqs-beforeReqs)
	}

	caps, err := sess.GetCapabilities(context.Background())
	if err != nil {
		t.Fatalf("GetCapabilities: %v", err)
	}
	if len(caps.LiveGrants) != 1 || caps.LiveGrants[0].GrantID != grantID || caps.LiveGrants[0].Target != fffdTarget {
		t.Fatalf("U+FFFD grant was disturbed: %+v", caps.LiveGrants)
	}
}

func TestInitTransportProbeErrorPreservesTypedCause(t *testing.T) {
	baseNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	gw := startTestGateway(t, baseNow)

	workDir := t.TempDir()
	env := map[string]string{
		EnvOrigin:      gw.origin,
		EnvServerCert:  gw.pinFile,
		EnvClientToken: gw.token,
		EnvDir:         filepath.Join(workDir, ".bx"),
	}
	if _, err := Init(t.Context(), InitOptions{
		Cwd:    workDir,
		Getenv: makeMapGetenv(env),
		Now:    gw.Now,
	}); err != nil {
		t.Fatalf("first Init: %v", err)
	}

	// Bound the probe ourselves. An unreachable UDP address may silently
	// discard the handshake rather than reporting a connection refusal.
	gw.server.Close()
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	_, err := Init(ctx, InitOptions{
		Cwd:    workDir,
		Getenv: makeMapGetenv(env),
		Now:    gw.Now,
	})
	if err == nil {
		t.Fatal("re-Init with stopped Baxter succeeded, want transport probe error")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("re-Init transport probe error = %v, want deadline exceeded", err)
	}
}

func TestWaitPendingMissingIDIsProtocolError(t *testing.T) {
	s := &GatewaySession{
		HTTPClient: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			t.Fatal("attempted to poll without a pending ID")
			return nil, nil
		})},
		Endpoint: EndpointConfig{Origin: tlsutil.CanonicalOrigin{Canonical: "https://127.0.0.1:8443"}},
	}
	_, err := s.WaitPendingStatus(t.Context(), "", strings.Repeat("a", 64), 1)
	var protocolErr *ProtocolError
	if !errors.As(err, &protocolErr) {
		t.Fatalf("wait error = %v, want a protocol error", err)
	}
}

func TestRemovedDiffCredentialCodeUsesGenericError(t *testing.T) {
	err := &RemoteAPIError{Status: http.StatusUnprocessableEntity, RawCode: "diff_contains_credentials"}
	if got := err.Error(); got != "Baxter error (422 diff_contains_credentials)" {
		t.Fatalf("unknown diff error = %q, want the generic unknown-code form", got)
	}
}

// GET /gw/v1/logs can return 32 MiB, which needs more than the 30-second
// control timeout on a slow link; its client allows Baxter's transfer
// timeout, and no more than a bounded margin beyond it.
func TestGetLogsAllowsLongTransfer(t *testing.T) {
	gw := startTestGateway(t, time.Date(2026, 7, 1, 10, 0, 0, 0, time.UTC))
	origHandler := gw.server.Handler
	gw.server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == RouteLogs {
			w.Header().Set("Content-Type", "application/x-ndjson")
			w.Header().Set(enrollproto.LogsTruncatedHeader, "true")
			_, _ = io.WriteString(w, "{\"msg\":\"a\"}\n")
			return
		}
		origHandler.ServeHTTP(w, r)
	})
	workDir := t.TempDir()
	gwDir := filepath.Join(workDir, ".bx")
	if _, err := Init(context.Background(), InitOptions{Cwd: workDir, Getenv: gw.env(gwDir), Now: gw.Now}); err != nil {
		t.Fatalf("Init: %v", err)
	}
	sess, err := OpenGatewaySession(context.Background(), SessionOptions{Cwd: workDir, Mode: CallModeControl, Getenv: gw.envNoToken(gwDir), Now: gw.Now})
	if err != nil {
		t.Fatalf("OpenGatewaySession: %v", err)
	}
	defer sess.Close()

	client, err := sess.logsHTTPClient()
	if err != nil {
		t.Fatal(err)
	}
	if client.Timeout < enrollproto.LogsTransferTimeout || client.Timeout > enrollproto.LogsTransferTimeout+time.Minute {
		t.Fatalf("logs client timeout = %v, want at least Baxter's %v and at most a minute more", client.Timeout, enrollproto.LogsTransferTimeout)
	}
	if sess.HTTPClient.Timeout >= enrollproto.LogsTransferTimeout {
		t.Fatalf("control client timeout = %v; only the logs client may wait that long", sess.HTTPClient.Timeout)
	}
	got, err := sess.GetLogs(context.Background())
	if err != nil || string(got.Lines) != "{\"msg\":\"a\"}\n" || !got.Truncated {
		t.Fatalf("GetLogs = %+v, %v", got, err)
	}
}

// GetLogs itself must use the long-transfer client: a body that keeps
// arriving after the ordinary control timeout still reads in full, while
// the session's control client gives up on the same response.
func TestGetLogsOutlastsControlTimeout(t *testing.T) {
	gw := startTestGateway(t, time.Date(2026, 7, 1, 10, 0, 0, 0, time.UTC))
	const (
		delay = 3 * time.Second
		first = "{\"msg\":\"a\"}\n"
		last  = "{\"msg\":\"b\"}\n"
		want  = first + last
	)
	origHandler := gw.server.Handler
	gw.server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == RouteLogs {
			w.Header().Set("Content-Type", "application/x-ndjson")
			w.Header().Set("Content-Length", strconv.Itoa(len(want)))
			_, _ = io.WriteString(w, first)
			_ = http.NewResponseController(w).Flush()
			select {
			case <-time.After(delay):
			case <-r.Context().Done():
				return
			}
			_, _ = io.WriteString(w, last)
			return
		}
		origHandler.ServeHTTP(w, r)
	})
	workDir := t.TempDir()
	gwDir := filepath.Join(workDir, ".bx")
	if _, err := Init(context.Background(), InitOptions{Cwd: workDir, Getenv: gw.env(gwDir), Now: gw.Now}); err != nil {
		t.Fatalf("Init: %v", err)
	}
	saved := defaultControlTimeout
	defaultControlTimeout = delay / 3
	t.Cleanup(func() { defaultControlTimeout = saved })
	sess, err := OpenGatewaySession(context.Background(), SessionOptions{Cwd: workDir, Mode: CallModeControl, Getenv: gw.envNoToken(gwDir), Now: gw.Now})
	if err != nil {
		t.Fatalf("OpenGatewaySession: %v", err)
	}
	defer sess.Close()

	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, sess.Endpoint.Origin.Canonical+RouteLogs, nil)
	if err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	if resp, err := sess.HTTPClient.Do(req); err != nil {
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("control logs request after %v: no response, read 0/%d bytes: %v", time.Since(started), len(want), err)
		}
	} else {
		body, readErr := io.ReadAll(resp.Body)
		resp.Body.Close()
		var h3err *http3.Error
		cancelled := errors.As(readErr, &h3err) && !h3err.Remote && h3err.ErrorCode == http3.ErrCodeRequestCanceled
		if resp.StatusCode != http.StatusOK || resp.ContentLength != int64(len(want)) ||
			len(body) == len(want) || !bytes.HasPrefix([]byte(want), body) ||
			!(errors.Is(readErr, context.DeadlineExceeded) || errors.Is(readErr, io.ErrUnexpectedEOF) || cancelled) {
			t.Errorf("control logs response after %v (timeout %v): status %d, Content-Length %d, read %d/%d bytes %q, error %v; want an interrupted HTTP 200 response", time.Since(started), defaultControlTimeout, resp.StatusCode, resp.ContentLength, len(body), len(want), body, readErr)
		}
	}
	started = time.Now()
	got, err := sess.GetLogs(context.Background())
	if err != nil || string(got.Lines) != want {
		t.Fatalf("GetLogs after %v: read %d/%d bytes %q, error %v; want both records", time.Since(started), len(got.Lines), len(want), got.Lines, err)
	}
}
