package gwclient

import (
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"
)

// Every provider's grant_missing denial names the missing pair, and gw prints
// the exact bx add command for it. Before, only GitHub pairs survived parsing.
func TestMissingGrantHintAllProviders(t *testing.T) {
	cases := []struct {
		name string
		need string
		want string
	}{
		{"aws", `{"permission":"aws:assume","target":"deploy","source_ip":"8.8.8.8"}`,
			`; run: bx add 'aws:assume=deploy' --source-ip '8.8.8.8'`},
		{"raw", `{"permission":"token:raw","target":"deploy-key"}`, `; run: bx add 'token:raw=deploy-key'`},
		{"token", `{"permission":"token:use","target":"api@https://api.example.com"}`,
			`; run: bx add 'token:use=api@https://api.example.com'`},
		{"ssh", `{"permission":"ssh:box:root:exec","target":"box"}`, `; run: bx add 'ssh:box:root:exec=box'`},
		{"sign", `{"permission":"sign:commit","target":""}`, `; run: bx add 'sign:commit'`},
		{"github", `{"permission":"github:issues:write","target":"Acme/widgets"}`,
			`; run: bx add 'github:issues:write=Acme/widgets'`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := parseRemoteAPIError(&http.Response{StatusCode: http.StatusForbidden, Header: make(http.Header)},
				[]byte(`{"error":{"code":"grant_missing","message":"x","need":[`+tc.need+`]}}`))
			got := FormatClientError(err)
			if !strings.HasPrefix(got, "Bxtion error (403 grant_missing): ") || !strings.HasSuffix(got, tc.want) {
				t.Fatalf("FormatClientError = %q, want suffix %q", got, tc.want)
			}
		})
	}
}

// A source IP on a non-AWS pair, or one that is not a canonical public
// address, is not something bx add accepts, so it is not printed.
func TestMissingGrantHintRejectsBadSourceIP(t *testing.T) {
	for _, need := range []string{
		`{"permission":"token:raw","target":"deploy-key","source_ip":"8.8.8.8"}`,
		`{"permission":"aws:assume","target":"deploy","source_ip":"10.0.0.1"}`,
	} {
		err := parseRemoteAPIError(&http.Response{StatusCode: http.StatusForbidden, Header: make(http.Header)},
			[]byte(`{"error":{"code":"grant_missing","message":"x","need":[`+need+`]}}`))
		if got := FormatClientError(err); strings.Contains(got, "bx add") {
			t.Fatalf("FormatClientError(%s) = %q, want no hint", need, got)
		}
	}
}

// gw names the AWS selection it could not match as the pair to add, with the
// selected source IP; before, it printed a TARGET placeholder.
func TestAWSSelectionMissingGrantHint(t *testing.T) {
	_, err := matchAWSSelection(AWSSelection{Target: "deploy", SourceIP: "8.8.8.8"}, nil, nil, nil, time.Now())
	if !errors.Is(err, ErrAWSGrant) {
		t.Fatalf("err = %v, want ErrAWSGrant", err)
	}
	want := `no matching AWS grant; run: bx add 'aws:assume=deploy' --source-ip '8.8.8.8'`
	if got := FormatClientError(err); got != want {
		t.Fatalf("FormatClientError = %q, want %q", got, want)
	}
	_, err = matchAWSSelection(AWSSelection{}, nil, []AWSTemplateCapability{{Name: "deploy"}, {Name: "prod", Refused: true}}, nil, time.Now())
	if want := "no matching AWS grant; add aws:assume for one of the templates deploy (bx caps --full shows their terms)"; FormatClientError(err) != want {
		t.Fatalf("no target: %q, want %q", FormatClientError(err), want)
	}
}

// A provider missing-grant error keeps the quoting of its hint intact: the
// display layer must not escape the hint's own backslashes again.
func TestMissingGrantErrorKeepsQuoting(t *testing.T) {
	err := newMissingGrantError(ErrRawGrant, ` for "A'B"`, []GrantNeed{{Permission: "github:contents:write", Target: "o/r@it's"}})
	want := `raw grant is missing or exhausted for "A'B"; run: bx add 'github:contents:write=o/r@it'\''s'`
	if got := FormatClientError(err); got != want {
		t.Fatalf("FormatClientError = %q, want %q", got, want)
	}
	if !errors.Is(err, ErrRawGrant) {
		t.Fatal("MissingGrantError does not unwrap to its sentinel")
	}
}

// A policy refusal prints Bxtion's explanation, which names what to do
// instead (or to ask the human); before, gw printed only a fixed phrase.
func TestPermissionDeniedPrintsGatewayMessage(t *testing.T) {
	parse := func(body string) error {
		return parseRemoteAPIError(&http.Response{StatusCode: http.StatusForbidden, Header: make(http.Header)}, []byte(body))
	}
	err := parse(`{"error":{"code":"permission_denied","message":"#7 is a pull request, not an issue. Use bx gh pr comment 7.\u001b[31m"}}`)
	want := `Bxtion error (403 permission_denied): request denied by Bxtion policy: #7 is a pull request, not an issue. Use bx gh pr comment 7.`
	if got := FormatClientError(err); !strings.HasPrefix(got, want) || strings.ContainsRune(got, 0x1b) || strings.ContainsRune(err.Error(), 0x1b) {
		t.Fatalf("FormatClientError = %q, want prefix %q and no raw escape", got, want)
	}
	long := parse(`{"error":{"code":"permission_denied","message":"` + strings.Repeat("é", 400) + `"}}`)
	if got := FormatClientError(long); len(got) > 600 || !strings.HasSuffix(got, "é") {
		t.Fatalf("long message not bounded on a rune boundary: %d bytes", len(got))
	}
}

// A resource-restricted AWS target standing access covers is named as
// standing access, with no bx add command, both for a selected template
// policy refuses and with no template selected.
func TestAWSSelectionStandingAlternative(t *testing.T) {
	templates := []AWSTemplateCapability{{Name: "deploy", Refused: true, AllowedTargets: []string{"deploy@arn:aws:s3:::bucket"}}}
	standing := []RuleSummary{{Permission: "aws:assume", Target: "deploy@arn:aws:s3:::bucket"}}
	_, err := matchAWSSelection(AWSSelection{Target: "deploy"}, nil, templates, standing, time.Now())
	want := "no matching AWS grant; Bxtion policy does not allow aws:assume=deploy: ask the human, " +
		"or use aws:assume=deploy@arn:aws:s3:::bucket instead (standing access: no bx add needed)"
	if got := FormatClientError(err); got != want {
		t.Fatalf("FormatClientError = %q, want %q", got, want)
	}
	_, err = matchAWSSelection(AWSSelection{}, nil, templates, standing, time.Now())
	want = "no matching AWS grant; Bxtion policy allows aws:assume only with a resource restriction: " +
		"aws:assume=deploy@arn:aws:s3:::bucket (standing access: no bx add needed)"
	if got := FormatClientError(err); got != want {
		t.Fatalf("FormatClientError = %q, want %q", got, want)
	}
}

// An AWS template policy refuses the agent gets ask the human, not a gw
// add command.
func TestAWSSelectionRefusedTemplate(t *testing.T) {
	templates := []AWSTemplateCapability{{Name: "deploy", Refused: true}}
	_, err := matchAWSSelection(AWSSelection{Target: "deploy"}, nil, templates, nil, time.Now())
	want := "no matching AWS grant; Bxtion policy does not allow aws:assume=deploy: ask the human"
	if got := FormatClientError(err); got != want {
		t.Fatalf("FormatClientError = %q, want %q", got, want)
	}
}

func TestCapabilityAlternativeHintRendered(t *testing.T) {
	issue := PairIssue{
		Alternative: &GrantNeed{
			Permission:     "work",
			Target:         "acme/app",
			Capability:     true,
			SourceIP:       "93.184.216.34",
			MaxRedemptions: 2,
		},
	}
	want := `run: bx add 'work=acme/app' --source-ip '93.184.216.34' --max-redemptions 2`
	if got := issue.AlternativeHint(); got != want {
		t.Fatalf("AlternativeHint() = %q, want %q", got, want)
	}
	noTarget := PairIssue{
		Alternative: &GrantNeed{
			Permission: "deploy",
			Capability: true,
			Standing:   true,
		},
	}
	if got := noTarget.AlternativeHint(); got != "deploy (standing access: no bx add needed)" {
		t.Fatalf("standing no-target AlternativeHint() = %q", got)
	}
	bad := PairIssue{
		Alternative: &GrantNeed{
			Permission: "bad:cap",
			Target:     "acme/app",
			Capability: true,
		},
	}
	if got := bad.AlternativeHint(); got != "" {
		t.Fatalf("invalid capability AlternativeHint() = %q, want empty", got)
	}
}

func TestGrantNeedRequiresIntentHint(t *testing.T) {
	got := formatGrantHintNeeds([]GrantNeed{{
		Permission:     "ssh:box1:agent",
		Target:         "box1",
		RequiresIntent: true,
	}})
	if !strings.Contains(got, "bx intent") || !strings.Contains(got, "bx wait") || strings.Contains(got, "bx add") || !strings.Contains(got, "ssh:box1:agent=box1") {
		t.Fatalf("expected intent-only advice for box1, got %q", got)
	}
}
