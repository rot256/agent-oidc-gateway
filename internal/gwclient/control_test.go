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

	"golang.org/x/crypto/ssh"

	"github.com/rot256/agent-oidc-gateway/internal/agentpki"
	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/aws"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/hcloudproxy/hetznerpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/namestore"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/tlsutil"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
)

func TestSanitizeDisplayAndMultilineAndCapabilities(t *testing.T) {
	// 1. Single-line SanitizeDisplayText: strips 7-bit & 8-bit CSI/OSC escapes
	// (including their parameter payloads), C0/C1 controls, bare CR, U+2028/U+2029,
	// Unicode Cf/BiDi overrides, and split-escape secrets.
	rawSingle := "err gwc_super_secret_token_12345 split gwc_\x1b[0msecrettok99 " +
		"\x1b[31mRED\x1b[0m \u009b32mGREEN\u009b0m " +
		"\x1b]8;;https://evil.example\x07CLICK\x1b]8;;\x07 " +
		"\u009d0;EVIL_TITLE\u009c\u202eRTL\u2066LRI\r\nok\tline2\rcr\u2028sep"
	gotSingle := SanitizeDisplayText(rawSingle)
	for _, forbidden := range []string{
		"gwc_super_secret_token_12345",
		"gwc_secrettok99",
		"secrettok99",
		"\x1b",
		"[31m",
		"32m",
		"evil.example",
		"EVIL_TITLE",
		"\u009b",
		"\u009d",
		"\u009c",
		"\u202e",
		"\u2066",
		"\r",
		"\n",
		"\t",
		"\u2028",
	} {
		if strings.Contains(gotSingle, forbidden) {
			t.Fatalf("SanitizeDisplayText leaked %q in %q", forbidden, gotSingle)
		}
	}
	for _, want := range []string{"[REDACTED]", "RED GREEN CLICK", "RTL", "ok line2 cr sep"} {
		if !strings.Contains(gotSingle, want) {
			t.Fatalf("SanitizeDisplayText missing %q in %q", want, gotSingle)
		}
	}

	// 2. Multiline SanitizeMultilineDisplayText: preserves LF and TAB for
	// Markdown while stripping CRLF->LF, bare CR, U+2028/U+2029, 7-bit/8-bit
	// escapes, C0/C1 controls, BiDi overrides, and secrets (with unclosed OSC
	// bounded at line end).
	rawDoc := "# Heading\r\n\t- item with gwd_secret_bearer_token_abcdef\n" +
		"unclosed \x1b]0;spoofed title\n" +
		"next \x1b[31mred\x1b[0m \u009b1mbold\u009b0m \u202ebidi\roverwrite\u2029end\n"
	gotDoc := SanitizeMultilineDisplayText(rawDoc)
	for _, forbidden := range []string{
		"gwd_secret_bearer_token_abcdef",
		"\x1b",
		"[31m",
		"spoofed title",
		"\u009b",
		"\u202e",
		"\r",
		"\u2029",
	} {
		if strings.Contains(gotDoc, forbidden) {
			t.Fatalf("SanitizeMultilineDisplayText leaked %q in %q", forbidden, gotDoc)
		}
	}
	for _, want := range []string{"# Heading\n\t- item with [REDACTED]\n", "next red bold bidioverwriteend\n"} {
		if !strings.Contains(gotDoc, want) {
			t.Fatalf("SanitizeMultilineDisplayText missing %q in %q", want, gotDoc)
		}
	}

	// 3. SanitizeCapabilities scrubs tokens and strips controls/BiDi across all fields.
	scopeSlice := []string{"staging[env=dev]\u202e"}
	caps := CapabilitiesResponse{
		GatewayVersion: "gwc_embedded_token_abcdef",
		MinGWVersion:   "v0.1.1\x1b[31m",
		PrincipalID:    "sha256:abc\x1b[31m",
		Name:           "app-00000000\u202e",
		Client:         "dev\rclient",
		Permissions: []PermissionCapability{{
			Permission:   "token:use",
			Description:  "Forward using gwh_secret_hetzner_token_123456\u009b31m",
			TargetFormat: "NAME@https://HOST\r",
		}},
		CommitIdentity: &CommitIdentityCapability{
			Name:  "Signer\u202e",
			Email: "signer@example.com\x07",
		},
		Secrets: []SecretCapability{{
			Name:         "api",
			Destinations: []string{"https://api.example.com"},
			Description:  "Uses gwc_ leaked gwc_embedded_token_abcdef",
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
	for _, forbidden := range []string{
		"gwh_secret_hetzner_token_123456",
		"gwc_embedded_token_abcdef",
		"\x1b",
		"[31m",
		"\u009b",
		"\u202e",
		"\x07",
		`\r`,
	} {
		if strings.Contains(jsonStr, forbidden) {
			t.Fatalf("SanitizeCapabilities JSON leaked %q:\n%s", forbidden, jsonStr)
		}
	}
	if !strings.Contains(cleanCaps.Secrets[0].Description, "Uses gwc_ leaked [REDACTED]") {
		t.Fatalf("expected bare prefix in prose to survive while token is redacted, got %q", cleanCaps.Secrets[0].Description)
	}

	// 4. Synthetic redaction coverage across accepted bootstrap token grammar
	// (including punctuation immediately after gwc_, 1-char suffixes, non-ASCII
	// suffixes, fixed-length 47/64-char wire tokens wrapped across lines, %5F
	// URL-encoded underscores, and upstream credential prefixes).
	for _, secret := range []string{
		"gwc_!@#$%^&*().+=~",
		"gwc_x",
		"gwc_.leading-dot/slash:colon?query=1&b=2",
		"gwc_αβγδε",
		"gwc_" + strings.Repeat("a", 43),
		"gwc_" + strings.Repeat("b", 43) + "!extra_punct",
		"gwd_" + strings.Repeat("c", 43),
		"gwh_" + strings.Repeat("d", 60),
		"gwc%5F" + strings.Repeat("e", 43),
		"gwd%5f!punct_token",
		"cfat_secret_cf_api_token_123",
		"ghp_secretGitHubPAT123456",
		"ghs_secretInstallationToken123",
		"github_pat_11AAABBB_secret",
		"AGE-SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQQQQQ",
		"AKIAIOSFODNN7EXAMPLE",
		"ASIAIOSFODNN7EXAMPLE",
	} {
		in := "before " + secret + " after"
		got := SanitizeDisplayText(in)
		if got != "before [REDACTED] after" {
			t.Fatalf("SanitizeDisplayText(%q) = %q, want %q", in, got, "before [REDACTED] after")
		}
		// Also verify non-whitespace token boundaries (start-of-string, ':', '=', '"', '-', '/').
		for _, pfx := range []string{"", "tok:", "tok=", "\"", "prefix-", "https://example.org/"} {
			bounded := pfx + secret
			gotBounded := SanitizeDisplayText(bounded)
			if gotBounded != pfx+"[REDACTED]" {
				t.Fatalf("SanitizeDisplayText(%q) = %q, want %q", bounded, gotBounded, pfx+"[REDACTED]")
			}
		}
	}

	// Non-boundary substrings like "boroughs_east" / "boroughs_west" (containing
	// "ghs_" after an alphanumeric character) must remain completely intact,
	// while embedded full-length 47/64-char gateway wire bearers are still scrubbed.
	for _, safe := range []string{
		"boroughs_east",
		"boroughs_west",
		"example/manual-repo@boroughs_east",
		"example/manual-repo@boroughs_west",
		"https://data.example.org/boroughs_east/map.csv",
		"laughs_out_loud",
		"my_cfat_column",
		"abc_gwc_short",
	} {
		if got := SanitizeDisplayText(safe); got != safe {
			t.Fatalf("SanitizeDisplayText mangled non-secret %q -> %q", safe, got)
		}
	}
	for _, embedded := range []string{
		"gluedA" + "gwc_" + strings.Repeat("k", 43),
		"gluedB" + "gwd_" + strings.Repeat("m", 43),
		"gluedC" + "gwh_" + strings.Repeat("n", 60),
	} {
		got := SanitizeDisplayText(embedded)
		if !strings.HasSuffix(got, "[REDACTED]") || strings.Contains(got, "kkkk") || strings.Contains(got, "mmmm") || strings.Contains(got, "nnnn") {
			t.Fatalf("embedded wire bearer was not redacted: in=%q got=%q", embedded, got)
		}
	}

	for _, tc := range []struct {
		prefix string
		bodyN  int
	}{
		{"gwc_", 43},
		{"gwd_", 43},
		{"gwh_", 60},
	} {
		tok := tc.prefix + strings.Repeat("m", tc.bodyN-2) + "-_"
		for _, split := range []int{1, 3, 4, 15, len(tok) - 1} {
			wrapped := "before " + tok[:split] + "\r\n  " + tok[split:] + "\nafter"
			got := SanitizeMultilineDisplayText(wrapped)
			if got != "before [REDACTED]\nafter" {
				t.Fatalf("wrapped %s split=%d: got %q, want %q", tc.prefix, split, got, "before [REDACTED]\nafter")
			}
		}
	}

	// 5. Private-key BEGIN headers (split by \n, \r\n, spaces, invisible Cf
	// runes, C0/C1 controls, CSI escapes, C0-interrupted CSI, or CAN/SUB-canceled
	// CSI, with any label length including 64 and >64 chars, fake footers in OSC
	// escapes, two keys, or missing footers) redact from the first header to the
	// end of the field while preserving leading prose.
	long64 := strings.Repeat("A", 64)
	long80 := "CUSTOM-LONG-KEY-" + strings.Repeat("B", 80)
	pemCases := []struct {
		name string
		raw  string
	}{
		{
			name: "header_split_lf_crlf_spaces",
			raw:  "header\n- - - - - B E G I N\r\nR S A\nP R I V A T E\tK E Y - - - - -\nMIIEpAIBAAKCAQEAinertpayloadA==\n-----END RSA PRIVATE KEY-----\ntrailing",
		},
		{
			name: "header_split_zwsp_bidi_and_c0_interrupted_csi",
			raw:  "header\n-----BEGIN \x1b\u200b[3\x071mEC\u202e PRIVATE\u200c KEY-----\nINERT_EC_\u200dLINE_ONE\x07_TAIL==\nINERT_EC_\ufeffLINE_TWO\u009b32m_TAIL==",
		},
		{
			name: "header_split_can_sub_canceled_csi",
			raw:  "header\n-----BEGIN \x1b[31\x18PRIVATE \u009b32\x1aKEY-----\nMIIEvgIBADANBgkqhkiG9w0BAQEFAASC",
		},
		{
			name: "fake_footer_inside_osc_escape",
			raw:  "header\n-----BEGIN PRIVATE KEY-----\n\x1b]0;-----END PRIVATE KEY-----\x07\nMIIEvgIBADANBgkqhkiG9w0BAQEFAASC\nBKkwggSlAgEAAoIBAQC9inertline2==",
		},
		{
			name: "two_keys_sequential_and_nested",
			raw:  "header\n-----BEGIN PRIVATE KEY-----\nMIIEvgIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE KEY-----\nmiddle\n-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEAinertpayloadB==\n-----END RSA PRIVATE KEY-----",
		},
		{
			name: "long_label_64_chars",
			raw:  "header\n-----BEGIN " + long64 + " PRIVATE KEY-----\nMIIEvgIBADANBgkqhkiG9w0BAQEFAASC",
		},
		{
			name: "long_label_over_64_chars",
			raw:  "header\n-----BEGIN " + long80 + " PRIVATE KEY-----\nBKkwggSlAgEAAoIBAQC9inertline2==",
		},
		{
			name: "missing_footer",
			raw:  "header\n-----BEGIN\u200b OPENSSH PRIVATE KEY-----\nMIIEvgIBADANBgkqhkiG9w0BAQEFAASC\ninline_inert_key_head",
		},
		{
			name: "main_labels_dsa_and_encrypted",
			raw:  "header\n-----BEGIN DSA PRIVATE KEY-----\nMIIEvgIBADANBgkqhkiG9w0BAQEFAASC\n-----END DSA PRIVATE KEY-----\n-----BEGIN ENCRYPTED PRIVATE KEY-----\nBKkwggSlAgEAAoIBAQC9inertline2==",
		},
		{
			name: "hyphenated_and_mixed_case_labels",
			raw:  "header\n-----BEGIN -Custom-Mixed----Key- PRIVATE KEY-----\nMIIEvgIBADANBgkqhkiG9w0BAQEFAASC",
		},
		{
			name: "five_hyphen_label_and_cert_before_key",
			raw:  "header\n-----BEGIN CERTIFICATE-----\nCERT_OK\n-----END CERTIFICATE-----\n-----BEGIN FOO-----BAR PRIVATE KEY-----\nMIIEvgIBADANBgkqhkiG9w0BAQEFAASC",
		},
		{
			name: "anchor_without_begin",
			raw:  "header\n-----BEGIN CERTIFICATE-----\nCERT_OK\n-----END CERTIFICATE-----\norphan RSA PRIVATE KEY-----\nMIIEvgIBADANBgkqhkiG9w0BAQEFAASC",
		},
	}
	for _, tc := range pemCases {
		for fnName, fn := range map[string]func(string, ...string) string{
			"ScrubSecrets":                 ScrubSecrets,
			"SanitizeDisplayText":          SanitizeDisplayText,
			"SanitizeMultilineDisplayText": SanitizeMultilineDisplayText,
		} {
			got := fn(tc.raw)
			if !strings.Contains(got, "[REDACTED PRIVATE KEY]") {
				t.Fatalf("%s(%s): missing [REDACTED PRIVATE KEY] in %q", fnName, tc.name, got)
			}
			for _, leak := range []string{
				"PRIVATE KEY-----",
				"MIIEvg", "BKkwgg", "inertline2",
				"MIIEpA", "inertpayloadA", "inertpayloadB",
				"INERT_EC_", "LINE_ONE", "LINE_TWO", "_TAIL",
				"inline_inert_key_head", "middle", "trailing",
			} {
				if strings.Contains(got, leak) {
					t.Fatalf("%s(%s): leaked %q in %q", fnName, tc.name, leak, got)
				}
			}
			if !strings.Contains(got, "header") {
				t.Fatalf("%s(%s): lost leading prose in %q", fnName, tc.name, got)
			}
		}
	}

	certAndProse := "header\n-----BEGIN CERTIFICATE-----\nCERT_OK\n-----END CERTIFICATE-----\nordinary prose after cert"
	if got := ScrubSecrets(certAndProse); got != certAndProse {
		t.Fatalf("ScrubSecrets altered public cert + prose: %q", got)
	}
	if got := SanitizeMultilineDisplayText(certAndProse); got != certAndProse {
		t.Fatalf("SanitizeMultilineDisplayText altered public cert + prose: %q", got)
	}

	// 6. CAN (0x18) and SUB (0x1A) cancel an in-progress CSI sequence without
	// consuming the following printable character ("Error" stays intact).
	for _, canceled := range []string{
		"prefix \x1b[31\x18Error suffix",
		"prefix \x1b[31\x1aError suffix",
		"prefix \u009b31\x18Error suffix",
		"prefix \u009b31\x1aError suffix",
	} {
		if got := SanitizeDisplayText(canceled); got != "prefix Error suffix" {
			t.Fatalf("SanitizeDisplayText(%q) = %q, want %q", canceled, got, "prefix Error suffix")
		}
		if got := SanitizeMultilineDisplayText(canceled); got != "prefix Error suffix" {
			t.Fatalf("SanitizeMultilineDisplayText(%q) = %q, want %q", canceled, got, "prefix Error suffix")
		}
	}

	for _, splitCred := range []string{
		"tok=ghp_head123\x07tailSecret456",
		"tok=ghp_head123\u200btailSecret456",
		"tok=\x1b[31mghp_head123\x1b[0mtailSecret456",
		"tok=AGE-SECRET-KEY-1\u200cQQQQQQQQQQtailSecret456",
		"tok=AKIA\u200dIOSFODNN7EXAMPLEtailSecret456",
	} {
		for fnName, fn := range map[string]func(string, ...string) string{
			"ScrubSecrets":                 ScrubSecrets,
			"SanitizeDisplayText":          SanitizeDisplayText,
			"SanitizeMultilineDisplayText": SanitizeMultilineDisplayText,
		} {
			got := fn(splitCred)
			if !strings.Contains(got, "[REDACTED]") || strings.Contains(got, "head123") || strings.Contains(got, "tailSecret456") {
				t.Fatalf("%s(%q) = %q, leaked split credential", fnName, splitCred, got)
			}
		}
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

func TestGetRequestStatusRejectsUnsafePathSegments(t *testing.T) {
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
		".",
		"..",
		"../capabilities",
		"ab23/456",
		`ab23\456`,
		"bad\x00id",
		"bad\nid",
	}
	for _, id := range badIDs {
		_, err := s.GetRequestStatus(context.Background(), id, 0)
		var apiErr *RemoteAPIError
		if !errors.As(err, &apiErr) || apiErr.Status != http.StatusNotFound || apiErr.Code != "request_not_found" {
			t.Errorf("GetRequestStatus(%q) err = %v, want 404 request_not_found", id, err)
		}
		_, err = s.WaitRequestStatus(context.Background(), id, 60)
		if !errors.As(err, &apiErr) || apiErr.Status != http.StatusNotFound || apiErr.Code != "request_not_found" {
			t.Errorf("WaitRequestStatus(%q) err = %v, want 404 request_not_found", id, err)
		}
	}
	if called {
		t.Fatal("unsafe request ID triggered an HTTP request")
	}
}

func TestGetRequestStatusAcceptsLegacy64HexID(t *testing.T) {
	const legacyID = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	baseNow := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	gw := startTestGateway(t, baseNow)

	var mu sync.Mutex
	var seenPaths []string
	origHandler := gw.server.Handler
	gw.server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == RouteRequests+"/"+legacyID {
			if _, apiErr := gw.svc.AuthenticateRequest(r); apiErr != nil {
				w.WriteHeader(apiErr.Status)
				return
			}
			mu.Lock()
			seenPaths = append(seenPaths, r.URL.Path)
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(RequestView{
				RequestID: legacyID,
				Status:    RequestStateApproved,
				CreatedAt: baseNow,
				ExpiresAt: baseNow.Add(15 * time.Minute),
			})
			return
		}
		origHandler.ServeHTTP(w, r)
	})

	workDir := t.TempDir()
	gwDir := filepath.Join(workDir, ".gw")
	if _, err := Init(context.Background(), InitOptions{
		Cwd:    workDir,
		Slug:   "legacy-id",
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

	got, err := sess.GetRequestStatus(context.Background(), legacyID, 0)
	if err != nil {
		t.Fatalf("GetRequestStatus(%q): %v", legacyID, err)
	}
	if got.RequestID != legacyID || got.Status != RequestStateApproved {
		t.Fatalf("GetRequestStatus = %+v, want approved %s", got, legacyID)
	}

	waited, err := sess.WaitRequestStatus(context.Background(), legacyID, 1)
	if err != nil {
		t.Fatalf("WaitRequestStatus(%q): %v", legacyID, err)
	}
	if waited.RequestID != legacyID || waited.Status != RequestStateApproved {
		t.Fatalf("WaitRequestStatus = %+v, want approved %s", waited, legacyID)
	}

	wantPath := RouteRequests + "/" + legacyID
	mu.Lock()
	paths := append([]string(nil), seenPaths...)
	mu.Unlock()
	if len(paths) != 2 || paths[0] != wantPath || paths[1] != wantPath {
		t.Fatalf("seen paths = %v, want two requests to %q", paths, wantPath)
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
				"lifetimes": {"default":"1h","maximum":"365d","options":["default"]},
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
	gwDir := filepath.Join(workDir, ".gw")
	if _, err := Init(context.Background(), InitOptions{
		Cwd:    workDir,
		Slug:   "fwd",
		Getenv: gw.env(gwDir),
		Now:    gw.Now,
	}); err != nil {
		t.Fatalf("Init: %v", err)
	}
	// Duplicate Init exercises probeActiveIdentityMTLS decoding CapabilitiesResponse with unknown fields.
	if _, err := Init(context.Background(), InitOptions{
		Cwd:    workDir,
		Slug:   "fwd",
		Getenv: gw.env(gwDir),
		Now:    gw.Now,
	}); !errors.Is(err, ErrActiveEnrollment) {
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
			RequestID: "aaaaaaaa",
			Status:    RequestStatePending,
			CreatedAt: baseNow,
			ExpiresAt: baseNow.Add(time.Hour),
			Reason:    strings.Repeat("x", 300),
		},
		{
			RequestID: "bbbbbbbb",
			Status:    RequestStateApproved,
			CreatedAt: baseNow,
			ExpiresAt: baseNow.Add(time.Hour),
			Reason:    strings.Repeat("y", 300),
		},
		{
			RequestID: "cccccccc",
			Status:    RequestStateDeclined,
			CreatedAt: baseNow,
			ExpiresAt: baseNow.Add(time.Hour),
			Reason:    strings.Repeat("z", 300),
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
	gwDir := filepath.Join(workDir, ".gw")
	if _, err := Init(context.Background(), InitOptions{
		Cwd:    workDir,
		Slug:   "paging",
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

	origHandler := gw.server.Handler
	gw.server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
	gwDir := filepath.Join(workDir, ".gw")
	if _, err := Init(context.Background(), InitOptions{
		Cwd:    workDir,
		Slug:   "wait-retry",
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
	blockID := "bbbbbbbb"
	entered := make(chan struct{})
	prevHandler := gw.server.Handler
	gw.server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == RouteRequests+"/"+blockID {
			close(entered)
			<-r.Context().Done()
			return
		}
		prevHandler.ServeHTTP(w, r)
	})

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
	srv  *http.Server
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

	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	origin := "https://" + rawLn.Addr().String()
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
			Access: config.Duration(time.Hour),
		},
		GitHub: githubpolicy.GitHubConfig{
			Identity: githubpolicy.GitIdentity{
				Name:  "Gateway Signer",
				Email: "signer@example.com",
			},
			Repos: map[string]githubpolicy.RepoPolicy{
				"example/auto-repo": {AllowedBases: []string{"main"}},
			},
		},
		SSH: sshpolicy.SSHConfig{
			CAKey: testEd25519KeyPEM(t),
		},
		Signing: sshpolicy.SigningConfig{
			Key: testEd25519KeyPEM(t),
		},
		Boxes: map[string]sshpolicy.BoxConfig{
			"box1": {
				Host:     "box1.internal:22",
				HostKey:  "ssh-ed25519 AAAA",
				Accounts: map[string]sshpolicy.BoxAccountConfig{"agent": {Key: "k"}},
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
				Value:        "super-secret-upstream-api-value",
				Destinations: []string{"https://api.example.com"},
				Inject:       secretpolicy.InjectConfig{Header: "Authorization: Bearer {}"},
			},
		},
		Hetzner: hetznerpolicy.HetznerConfig{
			Projects: map[string]hetznerpolicy.HetznerProjectConfig{
				"staging": {Token: "hetzner-secret-tok", ScopeLabelKeys: []string{"env"}},
			},
		},
		CredentialGroups: map[string][]string{
			"auto-read":   {"github:read example/auto-repo", "github:read example/missing"},
			"auto-aws":    {"aws:assume ip-role"},
			"auto-hcloud": {"hcloud:write staging*", "hcloud:dangerous staging*"},
			"manual-gh":   {"github:write example/*", "github:read example/manual-repo", "sign:commit"},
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
	tlsLn := tls.NewListener(rawLn, tlsCfg)

	baseHandler := mgr.AgentHandler()
	rt.srv = &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
		}),
	}
	go func() { _ = rt.srv.Serve(tlsLn) }()

	t.Cleanup(func() {
		_ = rt.srv.Close()
		_ = mgr.Close()
	})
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
	gwDir := filepath.Join(workDir, ".gw")

	// 1. Enroll workspace and verify duplicate Init probes GET /gw/v1/capabilities
	// on the real credservice.AgentHandler() and refuses replacement.
	initRes, err := Init(context.Background(), InitOptions{
		Cwd:    workDir,
		Slug:   "ctrl",
		Getenv: rt.env(gwDir),
		Now:    rt.Now,
	})
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	if _, err := Init(context.Background(), InitOptions{
		Cwd:    workDir,
		Slug:   "ctrl",
		Getenv: rt.env(gwDir),
		Now:    rt.Now,
	}); !errors.Is(err, ErrActiveEnrollment) {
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
		if !errors.As(err, &apiErr) || apiErr.Status != http.StatusNotFound || apiErr.Code != "topic_not_found" {
			t.Fatalf("GetDocs(%q) err = %v, want 404 topic_not_found", badTopic, err)
		}
	}

	// 3. SubmitRequestRaw reaches the server's strict JSON v2 decoder unchanged:
	// duplicate keys and mis-cased keys are rejected with 400 invalid_json and
	// create zero grants.
	for _, badRaw := range []string{
		`{"pairs":[{"permission":"github:read","target":"example/auto-repo","lifetime":"1h","lifetime":"2h"}]}`,
		`{"Pairs":[{"permission":"github:read","target":"example/auto-repo"}]}`,
	} {
		_, rawErr := sess.SubmitRequestRaw(context.Background(), []byte(badRaw))
		var apiErr *RemoteAPIError
		if !errors.As(rawErr, &apiErr) || apiErr.Status != http.StatusBadRequest || apiErr.Code != "invalid_json" {
			t.Fatalf("SubmitRequestRaw(%s) err = %v, want 400 invalid_json", badRaw, rawErr)
		}
	}

	// 4. Rejection: mixed valid auto pair + invalid pairs + unapprovable pair
	// commits nothing and returns structured PairIssues without echoing secrets.
	_, err = sess.SubmitRequest(context.Background(), RequestSubmissionInput{
		Pairs: []PairInput{
			{Permission: "github:read", Target: "example/auto-repo"},
			{Permission: "gwc_pasted_secret_9999", Target: "foo"},
			{Permission: "github:read", Target: "example/auto-repo", Lifetime: "0s"},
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
			{Permission: "github:read", Target: "example/auto-repo", Lifetime: "1h", Refresh: &falseVal},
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
			{Permission: "github:read", Target: "example/auto-repo@topic", Lifetime: "30m", Refresh: &falseVal},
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
			{Permission: "github:read", Target: "example/auto-repo@topic", Lifetime: "2h", Refresh: &falseVal},
		},
	})
	if err != nil {
		t.Fatalf("SubmitRequest extension: %v", err)
	}
	if subExt.Pairs[0].Outcome != "extension" || subExt.Pairs[0].GrantID == subNew.Pairs[0].GrantID {
		t.Fatalf("expected extension with distinct grant ID, got %+v", subExt.Pairs[0])
	}

	relBranch, err := sess.Release(context.Background(), ReleaseInput{
		Pairs: []ReleasePair{{Permission: "github:read", Target: "example/auto-repo@topic"}},
	})
	if err != nil {
		t.Fatalf("Release branch pair: %v", err)
	}
	if len(relBranch.ReleasedGrantIDs) != 1 || relBranch.ReleasedGrantIDs[0] != subExt.Pairs[0].GrantID ||
		len(relBranch.Remaining) != 1 || relBranch.Remaining[0].GrantID != subNew.Pairs[0].GrantID {
		t.Fatalf("unexpected branch release result: %+v", relBranch)
	}

	// 6. Pending manual requests submitted through the real POST /gw/v1/requests
	// route on mgr.AgentHandler(): list, paginate, long-poll approve, decline,
	// and release cancellation with deterministic ?wait= synchronization.
	pending1, err := sess.SubmitRequest(context.Background(), RequestSubmissionInput{
		Reason: "Deploy hotfix",
		Pairs:  []PairInput{{Permission: "github:write", Target: "example/test-repo"}},
	})
	if err != nil || pending1.Status != RequestStatePending || pending1.RequestID == "" || pending1.ApprovalURL == "" {
		t.Fatalf("SubmitRequest pending1: %+v, err=%v", pending1, err)
	}
	pending2, err := sess.SubmitRequest(context.Background(), RequestSubmissionInput{
		Reason: "Sign tag",
		Pairs:  []PairInput{{Permission: "sign:commit"}},
	})
	if err != nil || pending2.Status != RequestStatePending {
		t.Fatalf("SubmitRequest pending2: %+v, err=%v", pending2, err)
	}
	pending3, err := sess.SubmitRequest(context.Background(), RequestSubmissionInput{
		Reason: "Read manual repo",
		Pairs:  []PairInput{{Permission: "github:read", Target: "example/manual-repo"}},
	})
	if err != nil || pending3.Status != RequestStatePending {
		t.Fatalf("SubmitRequest pending3: %+v, err=%v", pending3, err)
	}

	allReqs, err := sess.ListAllRequests(context.Background())
	if err != nil {
		t.Fatalf("ListAllRequests: %v", err)
	}
	if len(allReqs) != 3 {
		t.Fatalf("len(allReqs) = %d, want 3", len(allReqs))
	}

	p1, err := sess.ListRequests(context.Background(), 1, "")
	if err != nil || len(p1.Requests) != 1 || p1.NextCursor == "" {
		t.Fatalf("page 1: %+v, err=%v", p1, err)
	}
	p2, err := sess.ListRequests(context.Background(), 1, p1.NextCursor)
	if err != nil || len(p2.Requests) != 1 || p2.Requests[0].RequestID == p1.Requests[0].RequestID {
		t.Fatalf("page 2: %+v, err=%v", p2, err)
	}

	// Deterministic approve triggered once server receives ?wait= for pending1.
	approveDone := make(chan error, 1)
	rt.onFirstWait(pending1.RequestID, func() {
		view, vErr := rt.mgr.ReviewRequest(context.Background(), pending1.RequestID, rt.approver, nil)
		if vErr != nil {
			approveDone <- vErr
			return
		}
		_, aErr := rt.mgr.ApproveRequest(credservice.WithRequestNonce(credservice.WithApprovalTerms(context.Background(), view.Terms), view.RequestNonce), pending1.RequestID, rt.approver, nil)
		approveDone <- aErr
	})
	waited1, err := sess.WaitRequestStatus(context.Background(), pending1.RequestID, 60)
	if err != nil {
		t.Fatalf("WaitRequestStatus approve: %v", err)
	}
	if aErr := <-approveDone; aErr != nil {
		t.Fatalf("ApproveRequest: %v", aErr)
	}
	if waited1.Status != RequestStateApproved || len(waited1.Pairs) != 1 || waited1.Pairs[0].GrantID == "" {
		t.Fatalf("expected approved status with grant ID, got %+v", waited1)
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

	// Deterministic release cancellation once server receives ?wait= for pending3.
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
	relCancel, err := sess.Release(context.Background(), ReleaseInput{
		Pairs: []ReleasePair{{Permission: "github:read", Target: "example/manual-repo"}},
	})
	if err != nil {
		t.Fatalf("Release pending pair: %v", err)
	}
	if len(relCancel.CanceledRequestIDs) != 1 || relCancel.CanceledRequestIDs[0] != pending3.RequestID {
		t.Fatalf("expected pending3 canceled, got %+v", relCancel)
	}
	select {
	case wErr := <-waitErrCh:
		t.Fatalf("WaitRequestStatus on release failed: %v", wErr)
	case waited3 := <-waitCh:
		if waited3.Status != RequestStateCanceled || waited3.TerminalReason != "released_by_identity" {
			t.Fatalf("expected canceled status, got %+v", waited3)
		}
	}

	// Release --all clears all remaining live grants.
	relAll, err := sess.Release(context.Background(), ReleaseInput{All: true})
	if err != nil {
		t.Fatalf("Release all: %v", err)
	}
	if len(relAll.ReleasedGrantIDs) != 3 || len(relAll.Remaining) != 0 {
		t.Fatalf("expected 3 grants released (auto-repo, ip-role, approved test-repo), got %+v", relAll)
	}
}
