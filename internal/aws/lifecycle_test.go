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
	onScope      func(r *http.Request)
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
				if e.onScope != nil {
					e.onScope(r)
				}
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

func TestAWSSourceIPLockVendingAndForwardingHeadersIgnored(t *testing.T) {
	templates := map[string]aws.Template{
		"locked": {
			RoleARN:       testAWSRole,
			SessionPolicy: testAWSPolicy,
			SourceIPs:     []string{"93.184.216.0/24", "2606:2800:220::/48"},
		},
	}
	e := newAWSTestEnv(t, templates, []string{"aws:assume locked"})
	tok := e.grant(t, "", "locked").Tokens[0]

	// Forwarding headers must never alter or widen the enforced CIDRs.
	hdr := http.Header{
		"Authorization":   {tok.Token},
		"X-Forwarded-For": {"1.1.1.99"},
		"X-Real-IP":       {"1.1.1.99"},
		"Forwarded":       {"for=1.1.1.99"},
	}
	if out := e.get(tok.Destination, hdr); out.Code != http.StatusOK {
		t.Fatalf("vend locked template: %d %s", out.Code, out.Body)
	}
	policy := e.lastPolicy.Load().(string)
	for _, want := range []string{
		`"NotIpAddress":{"aws:SourceIp":["93.184.216.0/24","2606:2800:220::/48"]}`,
		`"Null":{"aws:SourceIp":"true"}`,
		`"BoolIfExists":{"aws:ViaAWSService":"false"}`,
	} {
		if !strings.Contains(policy, want) {
			t.Errorf("vended policy missing %s:\n%s", want, policy)
		}
	}
	if strings.Contains(policy, "1.1.1.99") {
		t.Fatalf("forwarding header leaked into policy: %s", policy)
	}
}

func TestAWSSourceIPFromAgentLifecycle(t *testing.T) {
	templates := map[string]aws.Template{
		"ceiling": {
			RoleARN:           testAWSRole,
			SessionPolicy:     testAWSPolicy,
			SourceIPs:         []string{"93.184.216.0/24", "2606:2800:220::/48"},
			SourceIPFromAgent: true,
		},
		"agent-only": {
			RoleARN:           testAWSRole,
			SessionPolicy:     testAWSPolicy,
			SourceIPFromAgent: true,
		},
		"static": {
			RoleARN:       testAWSRole,
			SessionPolicy: testAWSPolicy,
			SourceIPs:     []string{"93.184.216.0/24"},
		},
	}
	e := newAWSTestEnv(t, templates, []string{"aws:assume ceiling", "aws:assume agent-only", "aws:assume static"})
	ctx := t.Context()

	// Reject missing source_ip, auto-approved agent-only without ceiling, out-of-ceiling IP, CIDR ranges, unexpected source_ip, and conflicting duplicates.
	for name, pairs := range map[string][]credservice.PairInput{
		"missing required source_ip":    {{Permission: aws.Permission, Target: "ceiling"}},
		"missing agent-only source_ip":  {{Permission: aws.Permission, Target: "agent-only"}},
		"auto-approved without ceiling": {{Permission: aws.Permission, Target: "agent-only", SourceIP: "93.184.216.34"}},
		"outside ceiling":               {{Permission: aws.Permission, Target: "ceiling", SourceIP: "1.1.1.7"}},
		"range instead of single IP":    {{Permission: aws.Permission, Target: "ceiling", SourceIP: "93.184.216.0/24"}},
		"host cidr instead of ip":       {{Permission: aws.Permission, Target: "ceiling", SourceIP: "93.184.216.34/32"}},
		"unexpected on static":          {{Permission: aws.Permission, Target: "static", SourceIP: "93.184.216.34"}},
		"conflicting duplicate pairs": {
			{Permission: aws.Permission, Target: "ceiling", SourceIP: "93.184.216.34"},
			{Permission: aws.Permission, Target: "ceiling", SourceIP: "93.184.216.35"},
		},
	} {
		if _, err := e.mgr.RequestAccess(ctx, credservice.RequestAccessInput{Pairs: pairs}); err == nil {
			t.Errorf("%s: RequestAccess unexpectedly succeeded", name)
		}
	}

	// Valid IPv4 inside ceiling (with duplicate matching IP deduplicated): vends with exact /32, NOT the /24 ceiling.
	res1, err := e.mgr.RequestAccess(ctx, credservice.RequestAccessInput{
		Pairs: []credservice.PairInput{
			{Permission: aws.Permission, Target: "ceiling", SourceIP: "93.184.216.34"},
			{Permission: aws.Permission, Target: "ceiling", SourceIP: "93.184.216.34"},
		},
	})
	if err != nil || len(res1.Tokens) != 1 {
		t.Fatalf("grant ip1: %+v, %v", res1, err)
	}
	tok1 := res1.Tokens[0]
	if tok1.SourceIP != "93.184.216.34" {
		t.Fatalf("IssuedToken.SourceIP = %q, want 93.184.216.34", tok1.SourceIP)
	}
	if out := e.get(tok1.Destination, http.Header{"Authorization": {tok1.Token}}); out.Code != http.StatusOK {
		t.Fatalf("vend ip1: %d %s", out.Code, out.Body)
	}
	p1 := e.lastPolicy.Load().(string)
	if !strings.Contains(p1, `"NotIpAddress":{"aws:SourceIp":["93.184.216.34/32"]}`) || strings.Contains(p1, "93.184.216.0/24") {
		t.Fatalf("expected exact /32 lock, got: %s", p1)
	}

	// Even when only ONE live handle exists, source_ip_from_agent requires source_ip on RotateToken.
	if _, err := e.mgr.RotateToken("", "", res1.SessionKey, credservice.PairInput{
		Permission: aws.Permission, Target: "ceiling",
	}); err == nil || !strings.Contains(err.Error(), "source_ip") {
		t.Fatalf("unqualified single-handle RotateToken error = %v, want error requiring source_ip", err)
	}
	if out := e.get(tok1.Destination, http.Header{"Authorization": {tok1.Token}}); out.Code != http.StatusOK {
		t.Fatalf("rejected unqualified RotateToken damaged existing handle: %d", out.Code)
	}

	// Mismatched source_ip on RotateToken must fail and leave the live handle intact.
	if _, err := e.mgr.RotateToken("", "", res1.SessionKey, credservice.PairInput{
		Permission: aws.Permission, Target: "ceiling", SourceIP: "93.184.216.99",
	}); err == nil {
		t.Fatal("RotateToken with wrong source_ip unexpectedly succeeded")
	}
	if out := e.get(tok1.Destination, http.Header{"Authorization": {tok1.Token}}); out.Code != http.StatusOK {
		t.Fatalf("mismatched RotateToken damaged existing handle: %d", out.Code)
	}

	// Same IP in same session is already covered and reports the existing handle with source_ip as reused.
	again, err := e.mgr.RequestAccess(ctx, credservice.RequestAccessInput{
		SessionKey: res1.SessionKey,
		Pairs:      []credservice.PairInput{{Permission: aws.Permission, Target: "ceiling", SourceIP: "93.184.216.34"}},
	})
	if err != nil || !again.AlreadyGranted || len(again.ReusedTokens) != 1 || again.ReusedTokens[0].SourceIP != "93.184.216.34" || len(again.Tokens) != 0 {
		t.Fatalf("same IP should be already granted with reused handle: %+v, %v", again, err)
	}

	// A new IP in the same session is NOT covered, issues a new grant and distinct token, and does not reuse tok1.
	res2, err := e.mgr.RequestAccess(ctx, credservice.RequestAccessInput{
		SessionKey: res1.SessionKey,
		Pairs:      []credservice.PairInput{{Permission: aws.Permission, Target: "ceiling", SourceIP: "2606:2800:0220::0007"}},
	})
	if err != nil || res2.AlreadyGranted || len(res2.Tokens) != 1 || len(res2.ReusedTokens) != 0 || res2.Tokens[0].Token == tok1.Token || res2.Tokens[0].SourceIP != "2606:2800:220::7" {
		t.Fatalf("new IP should issue a distinct grant and token: %+v, %v", res2, err)
	}
	tok2 := res2.Tokens[0]
	if out := e.get(tok2.Destination, http.Header{"Authorization": {tok2.Token}}); out.Code != http.StatusOK {
		t.Fatalf("vend ip2: %d %s", out.Code, out.Body)
	}
	p2 := e.lastPolicy.Load().(string)
	if !strings.Contains(p2, `"NotIpAddress":{"aws:SourceIp":["2606:2800:220::7/128"]}`) {
		t.Fatalf("expected canonical /128 lock, got: %s", p2)
	}

	// Refreshing tok1 later still binds to 93.184.216.34/32.
	e.seconds.Store(880)
	if out := e.get(tok1.Destination, http.Header{"Authorization": {tok1.Token}}); out.Code != http.StatusOK {
		t.Fatalf("refresh ip1: %d %s", out.Code, out.Body)
	}
	p1Refresh := e.lastPolicy.Load().(string)
	if !strings.Contains(p1Refresh, `"NotIpAddress":{"aws:SourceIp":["93.184.216.34/32"]}`) {
		t.Fatalf("refresh lost bound source_ip: %s", p1Refresh)
	}

	// Ambiguous RotateToken (two live handles differing only by source_ip, no selector) must fail without touching either handle.
	if _, err := e.mgr.RotateToken("", "", res1.SessionKey, credservice.PairInput{
		Permission: aws.Permission, Target: "ceiling",
	}); err == nil || !strings.Contains(err.Error(), "source_ip") {
		t.Fatalf("ambiguous RotateToken error = %v, want error asking for source_ip", err)
	}
	if out := e.get(tok1.Destination, http.Header{"Authorization": {tok1.Token}}); out.Code != http.StatusOK {
		t.Fatalf("ambiguous RotateToken invalidated ip1 handle: %d", out.Code)
	}
	if out := e.get(tok2.Destination, http.Header{"Authorization": {tok2.Token}}); out.Code != http.StatusOK {
		t.Fatalf("ambiguous RotateToken invalidated ip2 handle: %d", out.Code)
	}

	// RotateToken with source_ip rotates only that IP's token and leaves the other IP's handle live.
	rotated, err := e.mgr.RotateToken("", "", res1.SessionKey, credservice.PairInput{
		Permission: aws.Permission, Target: "ceiling", SourceIP: "93.184.216.34",
	})
	if err != nil || rotated.Token == "" || rotated.Token == tok1.Token || rotated.SourceIP != "93.184.216.34" {
		t.Fatalf("RotateToken(source_ip): %+v, %v", rotated, err)
	}
	if out := e.get(tok1.Destination, http.Header{"Authorization": {tok1.Token}}); out.Code != http.StatusForbidden {
		t.Fatalf("old token still worked after rotate: %d", out.Code)
	}
	if out := e.get(rotated.Destination, http.Header{"Authorization": {rotated.Token}}); out.Code != http.StatusOK {
		t.Fatalf("rotated token failed: %d", out.Code)
	}
	if out := e.get(tok2.Destination, http.Header{"Authorization": {tok2.Token}}); out.Code != http.StatusOK {
		t.Fatalf("other IP token affected by rotate: %d", out.Code)
	}
}

func TestAWSRotateTokenDoesNotCancelInFlightSiblingVend(t *testing.T) {
	templates := map[string]aws.Template{
		"ceiling": {
			RoleARN:           testAWSRole,
			SessionPolicy:     testAWSPolicy,
			SourceIPs:         []string{"93.184.216.0/24"},
			SourceIPFromAgent: true,
		},
	}
	e := newAWSTestEnv(t, templates, []string{"aws:assume ceiling"})
	ctx := t.Context()

	res1, err := e.mgr.RequestAccess(ctx, credservice.RequestAccessInput{
		Pairs: []credservice.PairInput{{Permission: aws.Permission, Target: "ceiling", SourceIP: "93.184.216.34", Lifetime: "10m"}},
	})
	if err != nil || len(res1.Tokens) != 1 {
		t.Fatalf("grant ip1: %+v, %v", res1, err)
	}
	res2, err := e.mgr.RequestAccess(ctx, credservice.RequestAccessInput{
		SessionKey: res1.SessionKey,
		Pairs:      []credservice.PairInput{{Permission: aws.Permission, Target: "ceiling", SourceIP: "93.184.216.35", Lifetime: "10m"}},
	})
	if err != nil || len(res2.Tokens) != 1 {
		t.Fatalf("grant ip2: %+v, %v", res2, err)
	}
	tok1, tok2 := res1.Tokens[0], res2.Tokens[0]
	wantDeadline := e.start.Add(10 * time.Minute)

	inFlight := make(chan struct{})
	release := make(chan struct{})
	var blockedPolicy atomic.Value
	e.onScope = func(r *http.Request) {
		pol := r.Form.Get("Policy")
		if strings.Contains(pol, "93.184.216.35/32") {
			blockedPolicy.Store(pol)
			close(inFlight)
			select {
			case <-release:
			case <-r.Context().Done():
			}
		}
	}

	done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		done <- e.get(tok2.Destination, http.Header{"Authorization": {tok2.Token}})
	}()

	select {
	case <-inFlight:
	case early := <-done:
		t.Fatalf("sibling vend returned before reaching fake STS: %d %s", early.Code, early.Body)
	}
	rotated, err := e.mgr.RotateToken("", "", res1.SessionKey, credservice.PairInput{
		Permission: aws.Permission, Target: "ceiling", SourceIP: "93.184.216.34",
	})
	if err != nil || rotated.Token == tok1.Token {
		close(release)
		t.Fatalf("RotateToken(ip1): %+v, %v", rotated, err)
	}
	close(release)

	siblingResp := <-done
	if siblingResp.Code != http.StatusOK {
		t.Fatalf("in-flight sibling vend failed across RotateToken: %d %s", siblingResp.Code, siblingResp.Body)
	}
	var creds struct {
		AccessKeyId string
		Expiration  time.Time
	}
	if err := json.Unmarshal(siblingResp.Body.Bytes(), &creds); err != nil {
		t.Fatal(err)
	}
	if creds.AccessKeyId == "" || !creds.Expiration.Equal(wantDeadline) {
		t.Fatalf("sibling credentials = %+v, want deadline %v", creds, wantDeadline)
	}
	if pol, _ := blockedPolicy.Load().(string); !strings.Contains(pol, wantDeadline.Format(time.RFC3339)) || !strings.Contains(pol, "93.184.216.35/32") {
		t.Fatalf("sibling policy lost bound IP or deadline: %s", pol)
	}
	if out := e.get(tok1.Destination, http.Header{"Authorization": {tok1.Token}}); out.Code != http.StatusForbidden {
		t.Fatalf("rotated-out token still worked: %d", out.Code)
	}
	if out := e.get(rotated.Destination, http.Header{"Authorization": {rotated.Token}}); out.Code != http.StatusOK {
		t.Fatalf("replacement token failed: %d %s", out.Code, out.Body)
	}
}

// Reproduces the wall-clock second-boundary crossing on a sliding (refresh: true)
// grant: approval at .891s produces a pre-vend expiry truncated to T+90s, and
// vending 114ms later at the next whole second legitimately slides the grant and
// embedded STS policy deadline forward by 1s.
func TestAWSSlidingGrantVendAcrossSecondBoundary(t *testing.T) {
	var nowUnixNano atomic.Int64
	start := time.Date(2030, 1, 2, 3, 4, 5, 891_000_000, time.UTC)
	nowUnixNano.Store(start.UnixNano())
	clock := func() time.Time { return time.Unix(0, nowUnixNano.Load()).UTC() }

	var lastPolicy atomic.Value
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		action := r.Form.Get("Action")
		d := 900
		if ds := r.Form.Get("DurationSeconds"); ds != "" {
			fmt.Sscan(ds, &d)
			if action != "AssumeRole" {
				lastPolicy.Store(r.Form.Get("Policy"))
			}
		}
		w.Header().Set("Content-Type", "text/xml")
		fmt.Fprintf(w, `<%[1]sResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><%[1]sResult><Credentials><AccessKeyId>ak</AccessKeyId><SecretAccessKey>sk</SecretAccessKey><SessionToken>st</SessionToken><Expiration>%[2]s</Expiration></Credentials></%[1]sResult></%[1]sResponse>`,
			action, clock().Add(time.Duration(d)*time.Second).Format(time.RFC3339))
	}))
	t.Cleanup(fake.Close)
	t.Setenv("AWS_ENDPOINT_URL_STS", fake.URL)

	cfg := &config.Config{
		Lifetimes:        config.LifetimesConfig{Access: config.Duration(90 * time.Second), SessionIdle: config.Duration(5 * time.Minute)},
		AWS:              aws.Config{Region: "us-east-1", AccessKeyID: "gw-key", SecretAccessKey: "gw-secret", Templates: testTemplates()},
		CredentialGroups: map[string][]string{"aws": {"aws:assume a"}},
		Access:           map[string]*config.AccessEntry{"aws": {None: true}},
	}
	mgr, err := credservice.NewUnlocked(cfg, auditlog.New(&bytes.Buffer{}, 50), credservice.WithClock(clock))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { mgr.Close() })

	res, err := mgr.RequestAccess(t.Context(), credservice.RequestAccessInput{
		Pairs: []credservice.PairInput{{Permission: aws.Permission, Target: "a"}},
	})
	if err != nil || len(res.Tokens) != 1 {
		t.Fatalf("request: %+v, %v", res, err)
	}
	capsBefore, err := mgr.Capabilities(t.Context(), "", res.SessionKey)
	if err != nil || len(capsBefore.LiveGrants) != 1 {
		t.Fatalf("capabilities before: %+v, %v", capsBefore, err)
	}
	before := capsBefore.LiveGrants[0].ExpiresAt.UTC().Truncate(time.Second)
	if got, want := before.Format(time.RFC3339), "2030-01-02T03:05:35Z"; got != want {
		t.Fatalf("pre-vend expiry = %s, want %s", got, want)
	}

	// Cross the wall-clock second boundary (+114ms) before vending.
	nowUnixNano.Store(start.Add(114 * time.Millisecond).UnixNano())
	req := httptest.NewRequest(http.MethodGet, res.Tokens[0].Destination, nil)
	req.Header.Set("Authorization", res.Tokens[0].Token)
	out := httptest.NewRecorder()
	mgr.ServeAWSCredentials(out, req)
	if out.Code != http.StatusOK {
		t.Fatalf("vend: %d %s", out.Code, out.Body)
	}
	var vended struct{ Expiration time.Time }
	if err := json.Unmarshal(out.Body.Bytes(), &vended); err != nil {
		t.Fatal(err)
	}
	capsAfter, err := mgr.Capabilities(t.Context(), "", res.SessionKey)
	if err != nil || len(capsAfter.LiveGrants) != 1 {
		t.Fatalf("capabilities after: %+v, %v", capsAfter, err)
	}
	after := capsAfter.LiveGrants[0].ExpiresAt.UTC().Truncate(time.Second)
	if got, want := vended.Expiration.UTC().Format(time.RFC3339), "2030-01-02T03:05:36Z"; got != want {
		t.Fatalf("vended expiration = %s, want %s (slid across second boundary)", got, want)
	}
	if vended.Expiration.Before(before) || vended.Expiration.After(after) {
		t.Fatalf("vended expiration %s outside [%s, %s]", vended.Expiration, before, after)
	}
	wantPolicy := `"DateGreaterThanEquals":{"aws:CurrentTime":["2030-01-02T03:05:36Z"]}`
	if pol, _ := lastPolicy.Load().(string); !strings.Contains(pol, wantPolicy) {
		t.Fatalf("scoped policy missing %s:\n%s", wantPolicy, pol)
	}
}
