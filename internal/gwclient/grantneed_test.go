package gwclient

import (
	"errors"
	"net/http"
	"strings"
	"testing"
)

// Every provider's grant_missing denial names the missing pair, and gw prints
// the exact bx add command for it. Before, only GitHub pairs survived parsing.
func TestMissingGrantHintAllProviders(t *testing.T) {
	cases := []struct {
		name string
		need string
		want string
	}{
		{"aws", `{"permission":"aws:ec2:DescribeInstances","target":"us-west-2"}`,
			`; run: bx add 'aws:ec2:DescribeInstances=us-west-2'`},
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
			if !strings.HasPrefix(got, "Baxter error (403 grant_missing): ") || !strings.HasSuffix(got, tc.want) {
				t.Fatalf("FormatClientError = %q, want suffix %q", got, tc.want)
			}
		})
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

// A policy refusal prints Baxter's explanation, which names what to do
// instead (or to ask the human); before, gw printed only a fixed phrase.
func TestPermissionDeniedPrintsGatewayMessage(t *testing.T) {
	parse := func(body string) error {
		return parseRemoteAPIError(&http.Response{StatusCode: http.StatusForbidden, Header: make(http.Header)}, []byte(body))
	}
	err := parse(`{"error":{"code":"permission_denied","message":"#7 is a pull request, not an issue. Use bx gh pr comment 7.\u001b[31m"}}`)
	want := `Baxter error (403 permission_denied): request denied by Baxter policy: #7 is a pull request, not an issue. Use bx gh pr comment 7.`
	if got := FormatClientError(err); !strings.HasPrefix(got, want) || strings.ContainsRune(got, 0x1b) || strings.ContainsRune(err.Error(), 0x1b) {
		t.Fatalf("FormatClientError = %q, want prefix %q and no raw escape", got, want)
	}
	long := parse(`{"error":{"code":"permission_denied","message":"` + strings.Repeat("é", 400) + `"}}`)
	if got := FormatClientError(long); len(got) > 600 || !strings.HasSuffix(got, "é") {
		t.Fatalf("long message not bounded on a rune boundary: %d bytes", len(got))
	}
}

func TestCapabilityAlternativeHintRendered(t *testing.T) {
	issue := PairIssue{
		Alternative: &GrantNeed{
			Permission:     "work",
			Target:         "acme/app",
			Capability:     true,
			MaxRedemptions: 2,
		},
	}
	want := `run: bx add 'work=acme/app' --max-redemptions 2`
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
