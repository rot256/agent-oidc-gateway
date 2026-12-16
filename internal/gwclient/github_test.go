package gwclient

import (
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"io"
	"net/http"
	"os/exec"
	"strings"
	"testing"
	"unicode"

	"github.com/rot256/agent-oidc-gateway/internal/errcode"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubapi"
	"github.com/rot256/agent-oidc-gateway/internal/gwcompat"
	"github.com/rot256/agent-oidc-gateway/internal/strictjson"
	"github.com/rot256/agent-oidc-gateway/internal/tlsutil"
)

func TestEncodeGitHubRequestEscapedCapAndErrorClassification(t *testing.T) {
	// Raw body is well under 256 KiB (~44 KiB), but control byte 0x01 escapes to 6-byte `\u0001`.
	const prefix = `{"repo":"Acme/widgets","title":"Title","body":"`
	const suffix = `"}`
	budget := githubapi.MaxRequestBytes - len(prefix) - len(suffix)
	exactBody := strings.Repeat("\x01", budget/6) + strings.Repeat("a", budget%6)

	payload, err := EncodeGitHubRequest(githubapi.IssueCreateInput{
		Repo:  "Acme/widgets",
		Title: "Title",
		Body:  &exactBody,
	})
	if err != nil || len(payload) != githubapi.MaxRequestBytes {
		t.Fatalf("exact cap: len=%d, err=%v (want %d, nil)", len(payload), err, githubapi.MaxRequestBytes)
	}

	overBody := exactBody + "a"
	if _, err := EncodeGitHubRequest(githubapi.IssueCreateInput{
		Repo:  "Acme/widgets",
		Title: "Title",
		Body:  &overBody,
	}); !errors.Is(err, ErrGitHubRequestTooLarge) {
		t.Fatalf("expected ErrGitHubRequestTooLarge, got %v", err)
	}

	// Authentication vs grant/policy error classification + shell-safe grant hint formatting.
	grantErr := parseRemoteAPIError(&http.Response{StatusCode: http.StatusForbidden, Header: make(http.Header)}, []byte(
		`{"error":{"code":"grant_missing","message":"missing","need":[`+
			`{"permission":"github:pull-requests:write","target":"Acme/widgets"},`+
			`{"permission":"github:contents:write","target":"Acme/widgets@agent/app/fix$(id);it's&ok"},`+
			`{"permission":"github:contents:write","target":"Acme/widgets@tag:v1 delete"},`+
			`{"permission":"notgithub:contents:read","target":"Acme/widgets"},`+
			`{"permission":"github:contents:read","target":""},`+
			`{"permission":"github:contents:write","target":"Acme/widgets@bad..branch"},`+
			`{"permission":"BAD ESC\u001b","target":"x"}]}}`,
	))
	if IsAuthenticationError(grantErr) {
		t.Fatal("grant_missing must not be classified as authentication error")
	}
	if !grantErr.isMissingGrant() {
		t.Fatal("expected isMissingGrant true")
	}
	wantHint := `run: bx add 'github:pull-requests:write=Acme/widgets' 'github:contents:write=Acme/widgets@agent/app/fix$(id);it'\''s&ok' 'github:contents:write=Acme/widgets@tag:v1 delete'`
	gotHint := grantErr.grantHint()
	if gotHint != wantHint {
		t.Fatalf("unexpected grant hint:\n got: %s\nwant: %s", gotHint, wantHint)
	}
	// Execute the rendered command's arguments in /bin/sh to verify zero shell expansion/injection.
	shCmd := strings.TrimPrefix(gotHint, "run: bx add ")
	shOut, err := exec.Command("/bin/sh", "-c", "for a in "+shCmd+"; do printf '%s\\n' \"$a\"; done").CombinedOutput()
	if err != nil {
		t.Fatalf("/bin/sh parse of hint failed: %v (%s)", err, shOut)
	}
	wantSh := "github:pull-requests:write=Acme/widgets\ngithub:contents:write=Acme/widgets@agent/app/fix$(id);it's&ok\ngithub:contents:write=Acme/widgets@tag:v1 delete\n"
	if string(shOut) != wantSh {
		t.Fatalf("/bin/sh evaluated args = %q, want %q", string(shOut), wantSh)
	}

	policyErr := &RemoteAPIError{Status: http.StatusForbidden, Code: errcode.PermissionDenied}
	if IsAuthenticationError(policyErr) {
		t.Fatal("permission_denied must not be classified as authentication error")
	}

	upstream422 := parseRemoteAPIError(&http.Response{StatusCode: http.StatusUnprocessableEntity, Header: make(http.Header)}, []byte(
		`{"error":{"code":"upstream_rejected","message":"GitHub rejected the request. Check the target and supplied fields."}}`,
	))
	if IsAuthenticationError(upstream422) || upstream422.isMissingGrant() {
		t.Fatalf("unexpected classification for 422 upstream_rejected: %v", upstream422)
	}
	if got := FormatGitHubAPIError(upstream422); !strings.Contains(got, "422 upstream_rejected") {
		t.Fatalf("FormatGitHubAPIError(422 upstream_rejected) = %q", got)
	}

	upgradeErr := parseRemoteAPIError(&http.Response{
		StatusCode: http.StatusUpgradeRequired,
		Header:     http.Header{gwcompat.MinimumHeader: []string{"v0.1.1"}},
	}, []byte("Upgrade bx to v0.1.1 or later.\n"))
	if IsAuthenticationError(upgradeErr) || upgradeErr.isMissingGrant() {
		t.Fatal("upgrade_required must not be classified as authentication or missing-grant error")
	}
	if got := FormatGitHubAPIError(upgradeErr); !strings.Contains(got, "Upgrade bx to v0.1.1 or later.") {
		t.Fatalf("FormatGitHubAPIError(upgradeErr) = %q", got)
	}

	for _, authErr := range []error{
		ErrWorkspaceNotFound,
		ErrNotEnrolled,
		ErrCertificateExpired,
		&RemoteAPIError{Status: http.StatusUnauthorized, Code: errcode.Unauthorized},
		&RemoteAPIError{Status: http.StatusForbidden, Code: errcode.EnrollmentExpired},
		&RemoteAPIError{Status: http.StatusForbidden, Code: errcode.ClientDisabled},
	} {
		if !IsAuthenticationError(authErr) {
			t.Fatalf("expected IsAuthenticationError true for %v", authErr)
		}
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestCallGitHubRawEnforces1MiBResultCap(t *testing.T) {
	var respSize int
	sess := &GatewaySession{
		Workspace:  &Workspace{},
		Generation: &LoadedGeneration{ID: "g1"},
		Endpoint:   EndpointConfig{Origin: tlsutil.CanonicalOrigin{Canonical: "https://127.0.0.1:8443"}},
		HTTPClient: &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if version, ok := strings.CutPrefix(r.UserAgent(), "bx/"); !ok || version == "" {
					t.Errorf("unexpected User-Agent %q", r.UserAgent())
				}
				const prefix = `{"excerpt":"`
				const suffix = `"}`
				fill := respSize - len(prefix) - len(suffix)
				body := prefix + strings.Repeat("x", fill) + suffix
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": []string{"application/json"}},
					Body:       io.NopCloser(strings.NewReader(body)),
					Request:    r,
				}, nil
			}),
		},
	}

	reqBytes, err := EncodeGitHubRequest(githubapi.CILogInput{Repo: "Acme/widgets", JobID: 1})
	if err != nil {
		t.Fatal(err)
	}

	// Exact 1 MiB response succeeds.
	respSize = githubapi.MaxResultBytes
	var okRes githubapi.CILogResult
	if err := sess.CallGitHubRaw(t.Context(), githubapi.CILog, reqBytes, &okRes); err != nil {
		t.Fatalf("exact 1 MiB response failed: %v", err)
	}

	// 1 MiB + 1 byte response is rejected by the 1 MiB GitHub route cap.
	respSize = githubapi.MaxResultBytes + 1
	var bigRes githubapi.CILogResult
	if err := sess.CallGitHubRaw(t.Context(), githubapi.CILog, reqBytes, &bigRes); err == nil {
		t.Fatal("expected 1 MiB + 1 byte response to be rejected")
	}
}

func TestEncodeGitHubRequestRejectsInvalidUTF8(t *testing.T) {
	body := ""
	raw := "work-\xff"
	for _, tc := range []struct {
		name string
		in   any
	}{
		{"pr_create_head", githubapi.PRCreateInput{Repo: "Acme/widgets", Title: "T", Body: &body, Head: raw}},
		{"pr_create_base", githubapi.PRCreateInput{Repo: "Acme/widgets", Title: "T", Body: &body, Head: "feat", Base: raw}},
		{"pr_list_head", githubapi.PRListInput{Repo: "Acme/widgets", Head: raw}},
		{"pr_list_base", githubapi.PRListInput{Repo: "Acme/widgets", Base: raw}},
		{"ci_runs_branch", githubapi.CIRunsInput{Repo: "Acme/widgets", Branch: raw}},
		{"repo_view_branch", githubapi.RepoViewInput{Repo: "Acme/widgets", IncludeReadme: true, Branch: raw}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			payload, err := EncodeGitHubRequest(tc.in)
			if !errors.Is(err, ErrInvalidUTF8) {
				t.Fatalf("EncodeGitHubRequest(%s) = (%q, %v), want ErrInvalidUTF8", tc.name, string(payload), err)
			}
			if errors.Is(err, ErrInvalidJSON) {
				t.Fatalf("EncodeGitHubRequest(%s) unexpectedly matched ErrInvalidJSON: %v", tc.name, err)
			}
		})
	}

	// Non-UTF-8 encoding failures (e.g. unmarshalable channel) must not be classified as ErrInvalidUTF8.
	_, err := EncodeGitHubRequest(struct{ Ch chan int }{Ch: make(chan int)})
	if errors.Is(err, ErrInvalidUTF8) {
		t.Fatalf("EncodeGitHubRequest(chan) unexpectedly matched ErrInvalidUTF8: %v", err)
	}
	var semErr *jsonv2.SemanticError
	if !errors.As(err, &semErr) {
		t.Fatalf("EncodeGitHubRequest(chan) = %v, want *jsonv2.SemanticError", err)
	}
}

func TestFormatGrantHintShellPortabilityCorpus(t *testing.T) {
	corpus := []struct {
		name        string
		target      string
		validGitHub bool
		noCommand   bool
		wantEscape  string
	}{
		{name: "ascii", target: "Acme/widgets@main", validGitHub: true},
		{name: "nbsp", target: "Acme/widgets@main\u00a0", validGitHub: true},
		{name: "zwj", target: "Acme/widgets@a\u200db", validGitHub: true, noCommand: true, wantEscape: `Acme/widgets@a\u200db`},
		{name: "variation_selector", target: "Acme/widgets@review\ufe0f", validGitHub: true, noCommand: true, wantEscape: `Acme/widgets@review\ufe0f`},
		{name: "default_ignorable", target: "Acme/widgets@main\u115f", validGitHub: true, noCommand: true, wantEscape: `Acme/widgets@main\u115f`},
		{name: "line_separator_u2028", target: "Acme/widgets@a\u2028b", validGitHub: true, noCommand: true, wantEscape: `Acme/widgets@a\u2028b`},
		{name: "paragraph_separator_u2029", target: "Acme/widgets@a\u2029b", validGitHub: true, noCommand: true, wantEscape: `Acme/widgets@a\u2029b`},
		{name: "tag_rune_e0001", target: "Acme/widgets@a\U000e0001b", validGitHub: true, noCommand: true, wantEscape: `Acme/widgets@a\U000e0001b`},
		{name: "single_quote", target: "Acme/widgets@it's", validGitHub: true},
		{name: "backslash", target: `Acme/widgets@a\b`, validGitHub: false},
		{name: "dollar", target: "Acme/widgets@a$HOME", validGitHub: true},
		{name: "newline", target: "Acme/widgets@a\nb", validGitHub: false, noCommand: true, wantEscape: `Acme/widgets@a\u000ab`},
	}

	shells := []string{"sh", "bash"}
	locales := []string{"C", "C.UTF-8"}

	for _, tc := range corpus {
		t.Run(tc.name, func(t *testing.T) {
			need := GrantNeed{Permission: "github:contents:write", Target: tc.target}
			hint := formatGrantHintNeeds([]GrantNeed{need})
			if hint == "" {
				t.Fatalf("formatGrantHintNeeds(%q) returned empty hint", tc.target)
			}

			if tc.validGitHub {
				rawBody, err := strictjson.Marshal(map[string]any{
					"error": map[string]any{
						"code":    "grant_missing",
						"message": "missing",
						"need":    []GrantNeed{need},
					},
				})
				if err != nil {
					t.Fatalf("marshal error envelope: %v", err)
				}
				grantErr := parseRemoteAPIError(&http.Response{StatusCode: http.StatusForbidden, Header: make(http.Header)}, rawBody)
				if len(grantErr.Need) != 1 || grantErr.Need[0] != need {
					t.Fatalf("parseRemoteAPIError Need = %+v, want [%+v]", grantErr.Need, need)
				}
				gotHint := grantErr.grantHint()
				if gotHint != hint {
					t.Fatalf("FormatGrantHint = %q, want %q", gotHint, hint)
				}
				if formatted := FormatGitHubAPIError(grantErr); !strings.Contains(formatted, gotHint) {
					t.Fatalf("FormatGitHubAPIError missing hint:\n got: %s\nwant substring: %s", formatted, gotHint)
				}
			}

			if tc.noCommand {
				if strings.Contains(hint, "run: bx add") {
					t.Fatalf("control/format target emitted a shell command: %q", hint)
				}
				if !strings.Contains(hint, "invisible characters") {
					t.Fatalf("no-command hint does not mention invisible characters: %q", hint)
				}
				if !strings.Contains(hint, tc.wantEscape) {
					t.Fatalf("no-command hint missing visible escape %q: %q", tc.wantEscape, hint)
				}
				for _, r := range hint {
					if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Variation_Selector, r) ||
						unicode.Is(unicode.Other_Default_Ignorable_Code_Point, r) || r == '\u2028' || r == '\u2029' {
						t.Fatalf("no-command hint emitted raw control/format/separator rune U+%04X in %q", r, hint)
					}
				}
				const jsonMarker = "use bx add --json - with "
				idx := strings.Index(hint, jsonMarker)
				if idx < 0 {
					t.Fatalf("no-command hint missing JSON payload marker: %q", hint)
				}
				var parsed struct {
					Pairs []GrantNeed `json:"pairs"`
				}
				if err := strictjson.Unmarshal([]byte(hint[idx+len(jsonMarker):]), &parsed); err != nil {
					t.Fatalf("unmarshal hint JSON payload: %v (hint=%q)", err, hint)
				}
				if len(parsed.Pairs) != 1 || parsed.Pairs[0] != need {
					t.Fatalf("decoded hint JSON pairs = %+v, want [%+v]", parsed.Pairs, need)
				}
				return
			}

			const prefix = "run: bx add "
			if !strings.HasPrefix(hint, prefix) {
				t.Fatalf("printable target hint = %q, want prefix %q", hint, prefix)
			}
			if strings.Contains(hint, "$'") {
				t.Fatalf("hint must use POSIX single-quoting, not ANSI-C $'...': %q", hint)
			}
			shArg := strings.TrimPrefix(hint, prefix)
			wantArg := need.Permission + "=" + need.Target
			for _, shellName := range shells {
				shellBin, err := exec.LookPath(shellName)
				if err != nil {
					t.Logf("skipping %s: %v", shellName, err)
					continue
				}
				for _, locale := range locales {
					cmd := exec.Command(shellBin, "-c", "set -- "+shArg+"; [ $# -eq 1 ] && printf '%s' \"$1\"")
					cmd.Env = []string{"LC_ALL=" + locale, "HOME=/should-not-expand"}
					out, err := cmd.CombinedOutput()
					if err != nil {
						t.Fatalf("%s (%s) eval of %q failed: %v (%q)", shellName, locale, hint, err, out)
					}
					if string(out) != wantArg {
						t.Fatalf("%s (%s) evaluated %q to %q (%x), want %q (%x)",
							shellName, locale, hint, string(out), out, wantArg, []byte(wantArg))
					}
				}
			}
		})
	}
}

func TestEncodeGitHubRequestDistinguishesUTF8FromSyntaxErrors(t *testing.T) {
	// Invalid UTF-8 in a string or raw JSON value maps to ErrInvalidUTF8 only.
	for _, tc := range []struct {
		name string
		in   any
	}{
		{name: "invalid_utf8_string", in: githubapi.PRCreateInput{Repo: "Acme/widgets", Head: "feat\xff"}},
		{name: "invalid_utf8_raw_message", in: json.RawMessage("\"bad\xff\"")},
		{name: "invalid_utf8_jsontext_value", in: jsontext.Value("\"bad\xff\"")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := EncodeGitHubRequest(tc.in)
			if !errors.Is(err, ErrInvalidUTF8) {
				t.Fatalf("EncodeGitHubRequest(%s) = %v, want ErrInvalidUTF8", tc.name, err)
			}
			if errors.Is(err, ErrInvalidJSON) {
				t.Fatalf("EncodeGitHubRequest(%s) unexpectedly matched ErrInvalidJSON: %v", tc.name, err)
			}
		})
	}

	// Valid ASCII with malformed JSON syntax maps to ErrInvalidJSON, not ErrInvalidUTF8.
	for _, tc := range []struct {
		name string
		in   any
	}{
		{name: "duplicate_members_raw_message", in: json.RawMessage(`{"a":1,"a":2}`)},
		{name: "duplicate_members_jsontext_value", in: jsontext.Value(`{"a":1,"a":2}`)},
		{name: "truncated_object_raw_message", in: json.RawMessage(`{`)},
		{name: "truncated_object_jsontext_value", in: jsontext.Value(`{`)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := EncodeGitHubRequest(tc.in)
			if !errors.Is(err, ErrInvalidJSON) {
				t.Fatalf("EncodeGitHubRequest(%s) = %v, want ErrInvalidJSON", tc.name, err)
			}
			if errors.Is(err, ErrInvalidUTF8) {
				t.Fatalf("EncodeGitHubRequest(%s) misclassified ASCII syntax error as ErrInvalidUTF8: %v", tc.name, err)
			}
			var synErr *jsontext.SyntacticError
			if !errors.As(err, &synErr) {
				t.Fatalf("EncodeGitHubRequest(%s) = %v, want wrapped *jsontext.SyntacticError", tc.name, err)
			}
			if got := FormatClientError(err); got != ErrInvalidJSON.Error() {
				t.Fatalf("FormatClientError(%s) = %q, want %q", tc.name, got, ErrInvalidJSON.Error())
			}
		})
	}
}
