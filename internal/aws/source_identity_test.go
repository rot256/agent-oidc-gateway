package aws_test

import (
	"bytes"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/aws"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	stsfake "github.com/rot256/agent-oidc-gateway/internal/testfixture/sts"
)

func TestAWSSourceIdentityFitsSTSLimit(t *testing.T) {
	stsPattern := regexp.MustCompile(`^[\w+=,.@-]{2,64}$`)
	now := time.Now().UTC().Truncate(time.Second)

	cases := []struct {
		name    string
		grantID string
		prefix  string
	}{
		{
			name:    "single grant",
			grantID: "gr_" + strings.Repeat("a", 64),
			prefix:  "gateway-gr_",
		},
		{
			name:    "union lease",
			grantID: "gr_union-" + strings.Repeat("b", 64),
			prefix:  "gateway-gr_union-",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			var assumeSource, assumeSession string
			srv := stsfake.NewServer(t, func() time.Time { return now }, func(_ *http.Request, call stsfake.Call) bool {
				if call.Form.Get("Action") == "AssumeRole" {
					mu.Lock()
					assumeSource = call.Form.Get("SourceIdentity")
					assumeSession = call.Form.Get("RoleSessionName")
					mu.Unlock()
				}
				return true
			})

			var audit bytes.Buffer
			cfg := aws.Config{
				Region:          "us-east-1",
				STSEndpointURL:  srv.URL,
				AccessKeyID:     "gw-key",
				SecretAccessKey: secret.New("gw-secret"),
				Templates: map[string]aws.Template{
					"a": {RoleARN: testAWSRole, SessionPolicy: testAWSPolicy, SourceIPFromAgent: new(false)},
				},
			}
			vendor := aws.NewVendor(cfg, auditlog.New(&audit, 100), func() time.Time { return now })
			lease := aws.NewLease(aws.Target{Template: "a"}, "")

			auditFn, err := vendor.Vend(t.Context(), lease, tc.grantID, func(*aws.Credentials, time.Time) (time.Time, error) {
				return now.Add(30 * time.Minute), nil
			})
			if err != nil {
				t.Fatalf("Vend failed: %v", err)
			}
			if auditFn != nil {
				auditFn()
			}

			mu.Lock()
			gotSource, gotSession := assumeSource, assumeSession
			mu.Unlock()

			if len(gotSource) != 64 {
				t.Fatalf("SourceIdentity len = %d (%q), want 64", len(gotSource), gotSource)
			}
			if !strings.HasPrefix(gotSource, tc.prefix) {
				t.Fatalf("SourceIdentity %q missing prefix %q", gotSource, tc.prefix)
			}
			if !stsPattern.MatchString(gotSource) {
				t.Fatalf("SourceIdentity %q violates STS pattern", gotSource)
			}
			if len(gotSession) != 64 || !stsPattern.MatchString(gotSession) {
				t.Fatalf("RoleSessionName %q (len=%d) violates STS constraints", gotSession, len(gotSession))
			}
			wantAudit := `"source_identity":"` + gotSource + `"`
			if !strings.Contains(audit.String(), wantAudit) {
				t.Fatalf("audit log missing %s:\n%s", wantAudit, audit.String())
			}
			wantGrantAudit := `"grant":"` + tc.grantID + `"`
			if !strings.Contains(audit.String(), wantGrantAudit) {
				t.Fatalf("audit log missing full grant ID %s:\n%s", wantGrantAudit, audit.String())
			}
		})
	}

	t.Run("sts fake enforces AWS 256-char SourceIdentity and 64-char RoleSessionName limits", func(t *testing.T) {
		srv := stsfake.NewServer(t, func() time.Time { return now }, func(_ *http.Request, _ stsfake.Call) bool { return true })
		postAssume := func(sessionName, sourceID string) (int, string) {
			t.Helper()
			form := url.Values{
				"Action":          {"AssumeRole"},
				"Version":         {"2011-06-15"},
				"RoleArn":         {testAWSRole},
				"RoleSessionName": {sessionName},
				"SourceIdentity":  {sourceID},
				"DurationSeconds": {"900"},
			}
			req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, srv.URL, strings.NewReader(form.Encode()))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			resp, err := srv.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if err != nil {
				t.Fatal(err)
			}
			return resp.StatusCode, string(body)
		}

		for _, n := range []int{64, 75, 256} {
			src := strings.Repeat("s", n)
			if code, body := postAssume("grant-ok", src); code != http.StatusOK || !strings.Contains(body, "<SourceIdentity>"+src+"</SourceIdentity>") {
				t.Fatalf("SourceIdentity len=%d: got status %d body=%s, want 200 echoing SourceIdentity", n, code, body)
			}
		}
		if code, body := postAssume("grant-ok", strings.Repeat("s", 257)); code != http.StatusBadRequest || !strings.Contains(body, "ValidationError") {
			t.Fatalf("SourceIdentity len=257: got status %d body=%s, want 400 ValidationError", code, body)
		}
		if code, body := postAssume(strings.Repeat("r", 65), "gateway-ok"); code != http.StatusBadRequest || !strings.Contains(body, "ValidationError") {
			t.Fatalf("RoleSessionName len=65: got status %d body=%s, want 400 ValidationError", code, body)
		}
	})
}
