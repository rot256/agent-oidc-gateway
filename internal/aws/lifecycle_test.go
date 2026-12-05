package aws_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/aws"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
)

type awsTestEnv struct {
	mgr          *credservice.Manager
	audit        *bytes.Buffer
	assume       atomic.Int64
	scope        atomic.Int64
	failAssume   atomic.Bool
	failScope    atomic.Bool
	seconds      atomic.Int64
	start        time.Time
	lastPolicy   atomic.Value
	assumePolicy atomic.Value
}

func newAWSTestEnv(t *testing.T, templates map[string]aws.Template, rules []string) *awsTestEnv {
	t.Helper()
	e := &awsTestEnv{audit: &bytes.Buffer{}, start: time.Now().UTC().Truncate(time.Second)}
	clock := func() time.Time { return e.start.Add(time.Duration(e.seconds.Load()) * time.Second) }
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		action := r.Form.Get("Action")
		d := 900
		scopingTemplate := r.Form.Get("DurationSeconds") == ""
		if !scopingTemplate {
			fmt.Sscan(r.Form.Get("DurationSeconds"), &d)
		}
		key := "parent"
		var fail bool
		if action == "AssumeRole" {
			e.assume.Add(1)
			e.assumePolicy.Store(r.Form.Get("Policy"))
			fail = e.failAssume.Load()
		} else {
			e.scope.Add(1)
			key = "scoped"
			if !scopingTemplate {
				e.lastPolicy.Store(r.Form.Get("Policy"))
				fail = e.failScope.Load()
			}
		}
		if fail {
			w.Header().Set("Content-Type", "text/xml")
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, `<ErrorResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><Error><Type>Sender</Type><Code>AccessDenied</Code><Message>no</Message></Error><RequestId>x</RequestId></ErrorResponse>`)
			return
		}
		w.Header().Set("Content-Type", "text/xml")
		fmt.Fprintf(w, `<%[1]sResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><%[1]sResult><Credentials><AccessKeyId>%[2]s-ak-%[4]d</AccessKeyId><SecretAccessKey>%[2]s-sk</SecretAccessKey><SessionToken>%[2]s-st</SessionToken><Expiration>%[3]s</Expiration></Credentials></%[1]sResult></%[1]sResponse>`,
			action, key, clock().Add(time.Duration(d)*time.Second).Format(time.RFC3339), e.scope.Load())
	}))
	t.Cleanup(fake.Close)
	t.Setenv("AWS_ENDPOINT_URL_STS", fake.URL)
	cfg := &config.Config{
		Lifetimes:        config.LifetimesConfig{Access: config.Duration(40 * time.Minute), SessionIdle: config.Duration(time.Hour)},
		AWS:              aws.Config{Region: "us-east-1", AccessKeyID: "gw-key", SecretAccessKey: "gw-secret", Templates: templates},
		CredentialGroups: map[string][]string{"aws": rules},
		Access:           map[string]*config.AccessEntry{"aws": {None: true}},
	}
	mgr, err := credservice.NewUnlocked(cfg, auditlog.New(e.audit, 100), credservice.WithClock(clock))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { mgr.Close() })
	e.mgr = mgr
	return e
}

func (e *awsTestEnv) grant(t *testing.T, sessionKey string, targets ...string) *credservice.RequestAccessResult {
	t.Helper()
	var pairs []credservice.PairInput
	for _, target := range targets {
		pairs = append(pairs, credservice.PairInput{Permission: aws.Permission, Target: target})
	}
	res, err := e.mgr.RequestAccess(t.Context(), credservice.RequestAccessInput{SessionKey: sessionKey, Pairs: pairs})
	if err != nil {
		t.Fatalf("request %v: %v", targets, err)
	}
	return res
}

func (e *awsTestEnv) get(path string, hdr http.Header) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, path, nil)
	for k, v := range hdr {
		req.Header[k] = v
	}
	out := httptest.NewRecorder()
	e.mgr.ServeAWSCredentials(out, req)
	return out
}

func testTemplates() map[string]aws.Template {
	role := "arn:aws:iam::123456789012:role/"
	return map[string]aws.Template{
		"a": {RoleARN: role + "a", SessionPolicy: testAWSPolicy},
		"b": {RoleARN: role + "b", SessionPolicy: testAWSPolicy},
	}
}

// IAM validates complete template documents, including ambiguous or misspelled keys.
func TestAWSTemplatePolicyReachesSTSUnchanged(t *testing.T) {
	for name, raw := range map[string]string{
		"lowercase key":   `{"statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}`,
		"duplicate key":   `{"Statement":[{"Effect":"Deny","Action":"*","Resource":"*"}],"Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}`,
		"non-object stmt": `{"Statement":[1,"x"]}`,
		"unknown top key": `{"Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}],"Sttement":[{"Effect":"Deny","Action":"iam:*","Resource":"*"}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			templates := testTemplates()
			templates["a"] = aws.Template{RoleARN: testAWSRole, SessionPolicy: raw}
			e := newAWSTestEnv(t, templates, []string{"aws:assume a"})
			e.failAssume.Store(true)
			tok := e.grant(t, "", "a").Tokens[0]
			out := e.get(tok.Destination, http.Header{"Authorization": {tok.Token}})
			if out.Code != http.StatusServiceUnavailable || e.assumePolicy.Load() != raw || e.scope.Load() != 0 {
				t.Fatal("gateway changed the template or vended credentials after STS rejected it")
			}
		})
	}
}

func TestAWSIssuanceFailureBackoff(t *testing.T) {
	for _, stage := range []string{"assume", "scope"} {
		t.Run(stage, func(t *testing.T) {
			e := newAWSTestEnv(t, testTemplates(), []string{"aws:assume a"})
			tok := e.grant(t, "", "a").Tokens[0]
			failing := &e.failAssume
			if stage == "scope" {
				failing = &e.failScope
			}
			failing.Store(true)
			get := func() *httptest.ResponseRecorder {
				return e.get(tok.Destination, http.Header{"Authorization": {tok.Token}})
			}
			for range 50 {
				out := get()
				if out.Code != http.StatusServiceUnavailable || out.Header().Get("Retry-After") != "5" {
					t.Fatalf("status %d, Retry-After %q", out.Code, out.Header().Get("Retry-After"))
				}
			}
			if calls, warnings := e.assume.Load(), strings.Count(e.audit.String(), "aws_credentials_unavailable"); calls != 1 || warnings != 1 {
				t.Fatalf("got %d AssumeRole calls and %d warnings during the burst", calls, warnings)
			}
			e.seconds.Store(5)
			if out := get(); out.Code != http.StatusServiceUnavailable || out.Header().Get("Retry-After") != "10" {
				t.Fatal("second consecutive failure did not double the delay")
			}
			failing.Store(false)
			e.seconds.Store(15)
			if out := get(); out.Code != http.StatusOK || e.assume.Load() != 3 {
				t.Fatal("issuance did not recover when the delay elapsed")
			}
			// A failure during refresh preserves unexpired credentials.
			e.seconds.Store(890)
			failing.Store(true)
			if out := get(); out.Code != http.StatusOK || e.assume.Load() != 4 {
				t.Fatal("refresh failure discarded unexpired credentials")
			}
		})
	}
}

func TestAWSEndpointAuth(t *testing.T) {
	e := newAWSTestEnv(t, testTemplates(), []string{"aws:assume a", "aws:assume b"})
	res := e.grant(t, "", "a", "a@arn:aws:s3:::example-bucket/x", "b")
	byTarget := map[string]credservice.IssuedToken{}
	for _, tok := range res.Tokens {
		byTarget[tok.AWSTarget] = tok
	}
	a, ax, b := byTarget["a"], byTarget["a@arn:aws:s3:::example-bucket/x"], byTarget["b"]
	if a.Token == "" || ax.Token == "" || b.Token == "" {
		t.Fatalf("tokens: %+v", res.Tokens)
	}
	deny := func(name, path string, hdr http.Header) {
		t.Helper()
		if out := e.get(path, hdr); out.Code == http.StatusOK {
			t.Errorf("%s: vended credentials: %s", name, out.Body)
		}
	}
	deny("no header", "/aws/creds/a", nil)
	deny("token for b on a", "/aws/creds/a", http.Header{"Authorization": {b.Token}})
	deny("token for a on b", "/aws/creds/b", http.Header{"Authorization": {a.Token}})
	deny("query token", "/aws/creds/a?token="+a.Token+"&Authorization="+a.Token, nil)
	deny("other header", "/aws/creds/a", http.Header{"X-Aws-Ec2-Metadata-Token": {a.Token}, "X-Authorization": {a.Token}, "Proxy-Authorization": {"Bearer " + a.Token}})
	deny("session key", "/aws/creds/a", http.Header{"Authorization": {res.SessionKey}})
	deny("upper token", "/aws/creds/a", http.Header{"Authorization": {strings.ToUpper(a.Token)}})
	deny("padded token", "/aws/creds/a", http.Header{"Authorization": {a.Token + " "}})
	deny("basic", "/aws/creds/a", http.Header{"Authorization": {"Basic " + a.Token}})
	deny("template case", "/aws/creds/A", http.Header{"Authorization": {a.Token}})
	deny("sub path", "/aws/creds/a/b", http.Header{"Authorization": {a.Token}})
	deny("traversal", "/aws/creds/b/../a", http.Header{"Authorization": {b.Token}})
	post := httptest.NewRequest(http.MethodPost, "/aws/creds/a", nil)
	post.Header.Set("Authorization", a.Token)
	out := httptest.NewRecorder()
	e.mgr.ServeAWSCredentials(out, post)
	if out.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST status %d", out.Code)
	}

	// The token, not the path, selects the scope. The whole-template and the
	// exact-resource token share a path and must get different policies.
	if out := e.get("/aws/creds/a", http.Header{"Authorization": {ax.Token}}); out.Code != http.StatusOK {
		t.Fatalf("scoped token: %d", out.Code)
	}
	scoped := e.lastPolicy.Load().(string)
	if out := e.get("/aws/creds/a", http.Header{"Authorization": {a.Token}}); out.Code != http.StatusOK {
		t.Fatalf("template token: %d", out.Code)
	}
	whole := e.lastPolicy.Load().(string)
	if !strings.Contains(scoped, `"NotResource":"arn:aws:s3:::example-bucket/x"`) || strings.Contains(whole, "NotResource") {
		t.Errorf("scope confusion:\nscoped=%s\nwhole=%s", scoped, whole)
	}
	// Separate tokens keep separate caches.
	if out := e.get("/aws/creds/a", http.Header{"Authorization": {ax.Token}}); !strings.Contains(out.Body.String(), "scoped-ak-2") {
		t.Errorf("scoped token did not get its own cached credentials: %s", out.Body)
	}
	for _, secret := range []string{"gw-secret", "parent-sk", "parent-st", "parent-ak"} {
		if strings.Contains(out.Body.String(), secret) || strings.Contains(e.audit.String(), secret) {
			t.Errorf("leaked %s", secret)
		}
	}
	if out := e.get(b.Destination, http.Header{"Authorization": {b.Token}}); out.Code != http.StatusOK {
		t.Fatalf("second template: %d", out.Code)
	}
	if err := e.mgr.ReleaseAccess(t.Context(), "", res.SessionKey); err != nil {
		t.Fatal(err)
	}
	calls := e.assume.Load()
	for _, tok := range res.Tokens {
		if out := e.get(tok.Destination, http.Header{"Authorization": {tok.Token}}); out.Code != http.StatusForbidden {
			t.Errorf("released template %s returned status %d", tok.AWSTarget, out.Code)
		}
	}
	if e.assume.Load() != calls {
		t.Error("released grant triggered another AssumeRole")
	}

}

func TestAWSNeverGrantVendsBoundedCredentials(t *testing.T) {
	e := newAWSTestEnv(t, testTemplates(), []string{"aws:assume a"})
	res, err := e.mgr.RequestAccess(t.Context(), credservice.RequestAccessInput{
		Pairs: []credservice.PairInput{{Permission: aws.Permission, Target: "a", Lifetime: "never"}},
	})
	if err != nil || len(res.Tokens) != 1 {
		t.Fatalf("never grant: %v, %+v", err, res)
	}
	tok := res.Tokens[0]
	auth := http.Header{"Authorization": {tok.Token}}
	for _, seconds := range []int64{0, 100000} {
		e.seconds.Store(seconds)
		out := e.get(tok.Destination, auth)
		if out.Code != http.StatusOK {
			t.Fatalf("vend at %ds: %d %s", seconds, out.Code, out.Body)
		}
		var response struct{ Expiration time.Time }
		if err := json.Unmarshal(out.Body.Bytes(), &response); err != nil {
			t.Fatal(err)
		}
		now := e.start.Add(time.Duration(seconds) * time.Second)
		if remaining := response.Expiration.Sub(now); remaining <= 0 || remaining > 15*time.Minute {
			t.Fatalf("credential expiry is %v away", remaining)
		}
		want := response.Expiration.Format(time.RFC3339)
		if policy := e.lastPolicy.Load().(string); !strings.Contains(policy, want) {
			t.Fatalf("policy has no bounded expiry %s: %s", want, policy)
		}
	}
	if err := e.mgr.ReleaseAccess(t.Context(), "", res.SessionKey); err != nil {
		t.Fatal(err)
	}
	if out := e.get(tok.Destination, auth); out.Code != http.StatusForbidden {
		t.Fatalf("released session vended: %d", out.Code)
	}
}

func TestAWSFiniteSlidingVendsAcrossPolicyDeadlineThenExpires(t *testing.T) {
	e := newAWSTestEnv(t, testTemplates(), []string{"aws:assume a"})
	res, err := e.mgr.RequestAccess(t.Context(), credservice.RequestAccessInput{
		Pairs: []credservice.PairInput{{Permission: aws.Permission, Target: "a", Lifetime: "1m"}},
	})
	if err != nil || len(res.Tokens) != 1 {
		t.Fatalf("finite grant: %+v, %v", res, err)
	}
	tok := res.Tokens[0]
	auth := http.Header{"Authorization": {tok.Token}}
	vend := func(wantSeconds int64) {
		t.Helper()
		out := e.get(tok.Destination, auth)
		if out.Code != http.StatusOK {
			t.Fatalf("vend returned %d %s", out.Code, out.Body)
		}
		var response struct{ Expiration time.Time }
		if err := json.Unmarshal(out.Body.Bytes(), &response); err != nil {
			t.Fatal(err)
		}
		want := e.start.Add(time.Duration(wantSeconds) * time.Second)
		if !response.Expiration.Equal(want) || !strings.Contains(e.lastPolicy.Load().(string), want.Format(time.RFC3339)) {
			t.Fatalf("vended expiry %v, want embedded policy deadline %v", response.Expiration, want)
		}
	}
	vend(60)
	e.seconds.Store(45)
	vend(105)
	e.seconds.Store(90)
	vend(150)
	e.seconds.Store(150)
	if out := e.get(tok.Destination, auth); out.Code != http.StatusForbidden {
		t.Fatalf("expired grant vended credentials: %d", out.Code)
	}
}
