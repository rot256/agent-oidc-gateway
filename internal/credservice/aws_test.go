package credservice

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/aws"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/enroll"
	"github.com/rot256/agent-oidc-gateway/internal/enrollproto"
	"github.com/rot256/agent-oidc-gateway/internal/errcode"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	stsfake "github.com/rot256/agent-oidc-gateway/internal/testfixture/sts"
)

const (
	awsFixed       = "fixed"
	awsBound       = "bound"
	awsOtherRole   = "other-role"
	awsSameRole    = "same-role"
	awsResource    = "arn:aws:s3:::example-bucket/object"
	awsTestPolicy  = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"},{"Effect":"Allow","Action":"sts:GetScopedCredentials","Resource":"*","Condition":{"NumericLessThanEqualsIfExists":{"sts:DurationSeconds":"900"}}}]}`
	awsTestRoleARN = "arn:aws:iam::123456789012:role/fixture"
	awsTestIPv4    = "93.184.216.10"
	awsTestIPv6    = "2606:2800:220::10"
)

type awsFixture struct {
	m       *Manager
	peer    *http.Request
	start   time.Time
	elapsed atomic.Int64
	mu      sync.Mutex
	calls   []stsfake.Call
}

func newAWSFixture(t *testing.T, before func(*http.Request, stsfake.Call) bool) *awsFixture {
	t.Helper()
	return newAuditedAWSFixture(t, before, io.Discard)
}

func newAuditedAWSFixture(t *testing.T, before func(*http.Request, stsfake.Call) bool, audit io.Writer) *awsFixture {
	t.Helper()
	return newConfiguredAWSFixture(t, before, audit, nil)
}

func newConfiguredAWSFixture(t *testing.T, before func(*http.Request, stsfake.Call) bool, audit io.Writer, configure func(*config.Config)) *awsFixture {
	t.Helper()
	f := &awsFixture{start: time.Now().UTC().Truncate(time.Second).Add(350 * time.Millisecond)}
	sts := stsfake.NewServer(t, f.now, func(r *http.Request, call stsfake.Call) bool {
		if call.Form.Get("Action") == "AssumeRole" {
			name, source := call.Form.Get("RoleSessionName"), call.Form.Get("SourceIdentity")
			if !strings.HasPrefix(name, "grant-gr_") || len(name) > 64 || !strings.HasPrefix(source, "gateway-gr_") || len(source) > 64 {
				t.Errorf("AssumeRole does not satisfy the documented role trust: name=%q source=%q", name, source)
				return false
			}
		}
		f.mu.Lock()
		f.calls = append(f.calls, call)
		f.mu.Unlock()
		return before == nil || before(r, call)
	})
	cfg := enrolled.Config(t, concConfig(t), f.now())
	cfg.AgentIdentity.CertLifetime = config.Duration(48 * time.Hour)
	cfg.CredentialGroups["aws-auto"] = []string{"aws:assume " + awsFixed, "aws:assume " + awsBound, "aws:assume " + awsOtherRole, "aws:assume " + awsSameRole}
	// Approved by a person: these tests exercise grants, which approval-free
	// rules would replace with standing access.
	cfg.Access["aws-auto"] = &config.AccessEntry{Principals: []string{"user:approver-1"}}
	template := aws.Template{
		RoleARN: awsTestRoleARN, SessionPolicy: awsTestPolicy, ExternalID: "external-fixture",
		SourceIPs: []string{"93.184.216.0/24", "2606:2800:220::/48"}, SourceIPFromAgent: new(false), AllowedRegions: []string{"us-east-1"},
	}
	cfg.AWS = aws.Config{
		Region: "us-east-1", STSEndpointURL: sts.URL, AccessKeyID: "fixture-issuer-key", SecretAccessKey: secret.New("fixture-issuer-secret"),
		Templates: map[string]aws.Template{awsFixed: template},
	}
	other := template
	other.RoleARN = "arn:aws:iam::123456789012:role/other"
	cfg.AWS.Templates[awsOtherRole] = other
	cfg.AWS.Templates[awsSameRole] = template
	template.SourceIPFromAgent = nil // unset defaults to true
	cfg.AWS.Templates[awsBound] = template
	if configure != nil {
		configure(cfg)
	}
	var err error
	f.m, err = NewUnlocked(cfg, auditlog.New(audit, 50), WithClock(f.now))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.m.Close() })
	f.peer, _ = enrolled.Request(t, f.m.AgentHandler(), enrolled.Origin, enrolled.Token)
	return f
}

func (f *awsFixture) now() time.Time { return f.start.Add(time.Duration(f.elapsed.Load())) }

func (f *awsFixture) grant(t *testing.T, peer *http.Request, target, ip, lifetime string) RequestPairResult {
	t.Helper()
	return f.requestGrant(t, peer, target, ip, lifetime, false)
}

func (f *awsFixture) requestGrant(t *testing.T, peer *http.Request, target, ip, lifetime string, refresh bool) RequestPairResult {
	t.Helper()
	out := controlResult[submission](t, control(f.m, t.Context(), peer, http.MethodPost, routeRequests,
		fmt.Sprintf(`{"pairs":[{"permission":"aws:assume","target":%q,"source_ip":%q,"lifetime":%q,"refresh":%t}]}`, target, ip, lifetime, refresh)), http.StatusOK)
	if out.Status == RequestPending {
		approved := approveRequest(t, f.m, out.RequestID)
		caps := controlResult[CapabilitiesResult](t, control(f.m, t.Context(), peer, http.MethodGet, routeCapabilities, ""), http.StatusOK)
		for _, g := range caps.LiveGrantTerms {
			if g.GrantID == approved.GrantID {
				return g
			}
		}
		t.Fatalf("approved grant missing: %+v", caps.LiveGrantTerms)
	}
	if out.Status != RequestApproved || len(out.Pairs) != 1 {
		t.Fatalf("unexpected grant result: %+v", out)
	}
	return out.Pairs[0]
}

func (f *awsFixture) vend(peer *http.Request, target, ip string) *httptest.ResponseRecorder {
	rr := httptest.NewRecorder()
	f.serveVend(rr, peer, target, ip)
	return rr
}

func (f *awsFixture) serveVend(w http.ResponseWriter, peer *http.Request, target, ip string) {
	r := httptest.NewRequest(http.MethodPost, enrolled.Origin+routeAWSCredentials,
		strings.NewReader(fmt.Sprintf(`{"target":%q,"source_ip":%q}`, target, ip)))
	r.TLS = peer.TLS
	r.Header.Set("X-Forwarded-For", "1.1.1.99")
	r.Header.Set("X-Real-IP", "1.1.1.99")
	r.Header.Set("Forwarded", "for=1.1.1.99")
	f.m.AgentHandler().ServeHTTP(w, r)
}

func (f *awsFixture) assertChain(t *testing.T, vend int, grantID string, end time.Time, restrictions ...string) time.Time {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	i := 3 * (vend - 1)
	if len(f.calls) != i+3 {
		t.Fatalf("got %d STS calls, want %d", len(f.calls), i+3)
	}
	parent, base, grant := f.calls[i], f.calls[i+1], f.calls[i+2]
	if parent.Form.Get("Action") != "AssumeRole" || !parent.SignedBy("fixture-issuer-key", "") ||
		parent.Form.Get("RoleArn") != awsTestRoleARN || parent.Form.Get("ExternalId") != "external-fixture" ||
		parent.Form.Get("DurationSeconds") != "900" || parent.Form.Get("Policy") != awsTestPolicy ||
		parent.Form.Get("SourceIdentity") != "gateway-"+grantID[:min(len(grantID), 56)] || parent.Form.Get("RoleSessionName") != "grant-"+grantID[:min(len(grantID), 58)] {
		t.Fatal("unexpected AssumeRole form or signer")
	}
	parentCreds, baseCreds := stsfake.VendCredentials(vend, "parent"), stsfake.VendCredentials(vend, "base")
	if base.Form.Get("Action") != "GetScopedCredentials" || base.Form.Has("DurationSeconds") ||
		base.Form.Get("Policy") != awsTestPolicy || !base.SignedBy(parentCreds.AccessKeyID, parentCreds.SessionToken) {
		t.Fatal("template policy was not reapplied to the AssumeRole credentials")
	}
	if grant.Form.Get("Action") != "GetScopedCredentials" ||
		!grant.SignedBy(baseCreds.AccessKeyID, baseCreds.SessionToken) {
		t.Fatal("final policy was not applied to the template-scoped credentials")
	}
	duration, err := strconv.Atoi(grant.Form.Get("DurationSeconds"))
	// The default scope is 300s, inside the fake parent and base's 900s
	// lifetime. The final request leaves five seconds of STS headroom.
	now := f.now()
	cutoff := end.Truncate(time.Second)
	if scopeEnd := now.Add(300 * time.Second).Truncate(time.Second); scopeEnd.Before(cutoff) {
		cutoff = scopeEnd
	}
	seconds := int(cutoff.Add(-5*time.Second).Sub(now) / time.Second)
	if err != nil || duration != seconds || duration < 1 {
		t.Fatalf("final STS duration %d (%v), want %d", duration, err, seconds)
	}
	policy := grant.Form.Get("Policy")
	restrictions = append(restrictions, `"DateGreaterThanEquals":{"aws:CurrentTime":["`+cutoff.UTC().Format(time.RFC3339)+`"]}`,
		`"Effect":"Deny","Action":"sts:*"`, `"StringNotEquals":{"aws:RequestedRegion":["us-east-1"]}`,
		`"Null":{"aws:SourceIp":"true"}`, `"BoolIfExists":{"aws:ViaAWSService":"false"}`)
	for _, want := range restrictions {
		if !strings.Contains(policy, want) {
			t.Errorf("final policy missing %s: %s", want, policy)
		}
	}
	if strings.Contains(policy, "1.1.1.99") {
		t.Fatal("forwarding headers affected the STS policy")
	}
	return now.Add(time.Duration(duration) * time.Second).Truncate(time.Second)
}

func (f *awsFixture) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

func TestAgentAWSVendAssumeRoleDurationRefusal(t *testing.T) {
	var calls atomic.Int32
	sts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		duration, err := strconv.Atoi(r.FormValue("DurationSeconds"))
		if r.FormValue("Action") != "AssumeRole" || err != nil || duration <= 3600 || duration > 7200 {
			t.Error("STS did not receive a long AssumeRole request")
		}
		w.Header().Set("Content-Type", "text/xml")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `<ErrorResponse><Error><Code>ValidationError</Code><Message>private STS detail</Message></Error></ErrorResponse>`)
	}))
	defer sts.Close()
	f := newConfiguredAWSFixture(t, nil, io.Discard, func(cfg *config.Config) {
		cfg.AWS.STSEndpointURL = sts.URL
		template := cfg.AWS.Templates[awsFixed]
		template.ScopeSeconds, template.MaxDurationSeconds = new(int64(7200)), 7200
		cfg.AWS.Templates[awsFixed] = template
	})
	f.grant(t, f.peer, awsFixed, "", "3h")
	for range 2 {
		rec := f.vend(f.peer, awsFixed, "")
		p := controlProblem(t, rec, http.StatusBadGateway)
		if p.Code != errcode.UpstreamUnavailable || !strings.Contains(p.Message, "MaxSessionDuration") ||
			strings.Contains(p.Message, "private STS detail") || rec.Header().Get("Retry-After") != "5" {
			t.Fatalf("unexpected duration refusal: %s", rec.Body.String())
		}
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("AssumeRole calls during backoff = %d, want 1", got)
	}
}

func TestAgentAWSVendExactTargetAndIP(t *testing.T) {
	f := newAWSFixture(t, nil)
	ctx := t.Context()
	p := controlProblem(t, control(f.m, ctx, nil, http.MethodPost, routeAWSCredentials, `{"target":"fixed"}`), http.StatusUnauthorized)
	if p.Code != errcode.Unauthorized {
		t.Fatalf("bootstrap authenticated AWS vend: %+v", p)
	}
	wrongMethod := control(f.m, ctx, f.peer, http.MethodGet, routeAWSCredentials, "")
	controlProblem(t, wrongMethod, http.StatusMethodNotAllowed)
	if wrongMethod.Header().Get("Allow") != http.MethodPost {
		t.Fatal("missing Allow header")
	}
	for _, body := range []string{
		`{"target":"fixed","grant_id":"gr_123"}`, `{"target":"fixed","target":"bound"}`,
		`{"target":"FIXED"}`, `{"target":"fixed@arn:aws:s3:::bucket/*"}`,
	} {
		controlProblem(t, control(f.m, ctx, f.peer, http.MethodPost, routeAWSCredentials, body), http.StatusBadRequest)
	}
	// A source IP without a target is not for anything the agent holds.
	if p := controlProblem(t, control(f.m, ctx, f.peer, http.MethodPost, routeAWSCredentials, `{"source_ip":"93.184.216.10"}`), http.StatusForbidden); p.Code != errcode.GrantMissing {
		t.Fatalf("targetless source IP with nothing to bind: %+v", p)
	}

	unknown := controlProblem(t, f.vend(f.peer, "unknown-template", ""), http.StatusBadRequest)
	if unknown.Code != errcode.InvalidTarget || len(unknown.Need) != 0 {
		t.Fatalf("unknown template was treated as a requestable grant: %+v", unknown)
	}

	scoped := awsFixed + "@" + awsResource
	f.grant(t, f.peer, awsFixed, "", "never")
	if p := controlProblem(t, f.vend(f.peer, scoped, ""), http.StatusForbidden); p.Code != errcode.GrantMissing ||
		len(p.Need) != 1 || p.Need[0] != (GrantNeed{Permission: aws.Permission, Target: scoped}) {
		t.Fatalf("unscoped grant used for scoped target: %+v", p)
	}
	f.elapsed.Add(1)
	second, _ := enrolled.Request(t, f.m.AgentHandler(), enrolled.Origin, enrolled.Token)
	otherGrant := f.grant(t, second, scoped, "", "5m")
	controlProblem(t, f.vend(second, awsFixed, ""), http.StatusForbidden)
	controlProblem(t, f.vend(second, scoped+"-sibling", ""), http.StatusForbidden)
	unexpectedIP := controlProblem(t, f.vend(second, scoped, awsTestIPv4), http.StatusBadRequest)
	if unexpectedIP.Code != errcode.InvalidSourceIP || !strings.Contains(unexpectedIP.Message, "Omit source_ip") {
		t.Fatalf("unexpected source IP gave incorrect guidance: %+v", unexpectedIP)
	}

	exactGrant := f.grant(t, f.peer, scoped, "", "5m")
	boundGrant := f.grant(t, f.peer, awsBound, awsTestIPv6, "5m")
	v4Grant := f.grant(t, f.peer, awsBound, awsTestIPv4, "5m")
	if p := controlProblem(t, f.vend(f.peer, awsBound, "93.184.216.11"), http.StatusForbidden); p.Code != errcode.GrantMissing ||
		len(p.Need) != 1 || p.Need[0].SourceIP != "93.184.216.11" {
		t.Fatalf("unexpected different IP result: %+v", p)
	}
	missingReq := controlProblem(t, control(f.m, ctx, f.peer, http.MethodPost, routeRequests,
		fmt.Sprintf(`{"pairs":[{"permission":"aws:assume","target":%q}]}`, awsBound)), http.StatusBadRequest)
	if len(missingReq.Pairs) != 1 || missingReq.Pairs[0].Code != errcode.SourceIPRequired {
		t.Fatalf("missing source_ip on POST /gw/v1/requests = %+v, want pair code source_ip_required", missingReq)
	}
	missingVend := controlProblem(t, f.vend(f.peer, awsBound, ""), http.StatusBadRequest)
	if missingVend.Code != errcode.SourceIPRequired {
		t.Fatalf("missing source_ip on POST /gw/v1/aws/credentials = %+v, want code source_ip_required", missingVend)
	}
	for _, ip := range []string{"1.1.1.1", "2606:2800:220::/48", "::ffff:93.184.216.10"} {
		badIP := controlProblem(t, f.vend(f.peer, awsBound, ip), http.StatusBadRequest)
		if badIP.Code != errcode.InvalidSourceIP {
			t.Fatalf("invalid source_ip %q = %+v, want code invalid_source_ip", ip, badIP)
		}
	}
	if f.callCount() != 0 {
		t.Fatal("a denied vend called STS")
	}

	fixedPolicy := `"NotIpAddress":{"aws:SourceIp":["93.184.216.0/24","2606:2800:220::/48"]}`
	resourcePolicy := `"NotResource":"` + awsResource + `"`
	for i, tc := range []struct {
		peer       *http.Request
		target, ip string
		grant      RequestPairResult
		policy     string
	}{
		{f.peer, scoped, "", exactGrant, fixedPolicy},
		{second, scoped, "", otherGrant, fixedPolicy},
		{f.peer, awsBound, "2606:2800:0220:0000::10", boundGrant, `"NotIpAddress":{"aws:SourceIp":["2606:2800:220::10/128"]}`},
		{f.peer, awsBound, awsTestIPv4, v4Grant, `"NotIpAddress":{"aws:SourceIp":["93.184.216.10/32"]}`},
	} {
		res := controlResult[aws.Credentials](t, f.vend(tc.peer, tc.target, tc.ip), http.StatusOK)
		want := stsfake.VendCredentials(i+1, "scoped")
		policies := []string{tc.policy}
		if tc.target == scoped {
			policies = append(policies, resourcePolicy)
		}
		expiry := f.assertChain(t, i+1, tc.grant.GrantID, *tc.grant.ExpiresAt, policies...)
		if res.AccessKeyID != want.AccessKeyID || res.SecretAccessKey.Reveal() != want.SecretAccessKey ||
			res.Token.Reveal() != want.SessionToken || !res.Expiration.Equal(expiry) {
			t.Fatalf("vend %d: wrong credential stage or expiry", i+1)
		}
		if again := controlResult[aws.Credentials](t, f.vend(tc.peer, tc.target, tc.ip), http.StatusOK); !sameAWSCredentials(again, res) {
			t.Fatalf("vend %d did not use its own cached credentials", i+1)
		}
		if f.callCount() != 3*(i+1) {
			t.Fatal("cache hit called STS")
		}
	}

	// Return to the first IP after the other IP populated its own cache.
	res := controlResult[aws.Credentials](t, f.vend(f.peer, awsBound, awsTestIPv6), http.StatusOK)
	if res.AccessKeyID != stsfake.VendCredentials(3, "scoped").AccessKeyID {
		t.Fatal("the second IP changed the first IP's cache")
	}
}

func TestAgentAWSVendUnionDeadlineIPAndCache(t *testing.T) {
	var log bytes.Buffer
	f := newAuditedAWSFixture(t, nil, &log)
	controlProblem(t, f.vend(f.peer, "", ""), http.StatusForbidden)
	first, second := awsBound+"@"+awsResource, awsBound+"@"+awsResource+"-second"
	short := f.grant(t, f.peer, first, awsTestIPv4, "2m")
	long := f.grant(t, f.peer, second, awsTestIPv4, "5m")

	out := controlResult[aws.Credentials](t,
		control(f.m, t.Context(), f.peer, http.MethodPost, routeAWSCredentials, `{}`), http.StatusOK)
	if again := controlResult[aws.Credentials](t, f.vend(f.peer, "", ""), http.StatusOK); !sameAWSCredentials(again, out) {
		t.Fatal("identical live members did not reuse the credential")
	}
	f.mu.Lock()
	calls := slices.Clone(f.calls)
	f.mu.Unlock()
	if len(calls) != 3 || calls[0].Form.Get("RoleArn") != awsTestRoleARN ||
		calls[0].Form.Get("Policy") != awsTestPolicy || calls[1].Form.Get("Policy") != awsTestPolicy ||
		!calls[2].SignedBy(stsfake.VendCredentials(1, "base").AccessKeyID, stsfake.VendCredentials(1, "base").SessionToken) ||
		out.AccessKeyID != stsfake.VendCredentials(1, "scoped").AccessKeyID {
		t.Fatal("combined vend did not issue one scoped credential")
	}
	source := calls[0].Form.Get("SourceIdentity")
	idPrefix, ok := strings.CutPrefix(source, "gateway-")
	name := calls[0].Form.Get("RoleSessionName")
	namePrefix, nameOK := strings.CutPrefix(name, "grant-")
	if !ok || !nameOK || len(source) != 64 || len(name) != 64 ||
		!strings.HasPrefix(idPrefix, "gr_union-") || !strings.HasPrefix(namePrefix, idPrefix) {
		t.Fatalf("unexpected union identity: %q (len=%d), name=%q (len=%d)", source, len(source), name, len(name))
	}
	f.m.audit.wait()
	assertAWSUnionAudit(t, log.String(), aws.AuditCredentialsIssued, source, short.GrantID, long.GrantID)
	policy := calls[2].Form.Get("Policy")
	for _, restriction := range []string{
		`"NotResource":["` + awsResource + `","` + awsResource + `-second"]`,
		`"aws:CurrentTime":["` + short.ExpiresAt.UTC().Format(time.RFC3339) + `"]`,
		`"NotIpAddress":{"aws:SourceIp":["` + awsTestIPv4 + `/32"]}`,
	} {
		if !strings.Contains(policy, restriction) {
			t.Errorf("combined policy missing %s: %s", restriction, policy)
		}
	}
	if !out.Expiration.Before(*short.ExpiresAt) {
		t.Fatalf("expiration %s exceeds member deadline %s", out.Expiration, short.ExpiresAt)
	}

	exact := controlResult[aws.Credentials](t, f.vend(f.peer, second, awsTestIPv4), http.StatusOK)
	f.assertChain(t, 2, long.GrantID, *long.ExpiresAt, `"NotResource":"`+awsResource+`-second"`)
	if exact.AccessKeyID == out.AccessKeyID || !exact.Expiration.After(out.Expiration) {
		t.Fatal("exact target reused the union or its shorter deadline")
	}
	controlResult[releaseResult](t, control(f.m, t.Context(), f.peer, http.MethodPost, routeRelease,
		fmt.Sprintf(`{"grant_ids":[%q]}`, short.GrantID)), http.StatusOK)
	if after := controlResult[aws.Credentials](t, f.vend(f.peer, "", ""), http.StatusOK); !sameAWSCredentials(after, exact) {
		t.Fatal("targetless vend after release did not use only the remaining grant")
	}
	if f.callCount() != 6 {
		t.Fatal("the remaining grant's own cache was not reused")
	}
}

func assertAWSUnionAudit(t *testing.T, log, message, source string, memberIDs ...string) {
	t.Helper()
	slices.Sort(memberIDs)
	hash := sha256.New()
	for _, id := range memberIDs {
		_, _ = hash.Write([]byte(id))
	}
	wantGrant := "gr_union-" + hex.EncodeToString(hash.Sum(nil))
	wantSource := "gateway-" + wantGrant[:56]
	count := 0
	for line := range strings.SplitSeq(log, "\n") {
		var event struct {
			Message string   `json:"msg"`
			Grant   string   `json:"grant"`
			Source  string   `json:"source_identity"`
			Grants  []string `json:"grants"`
		}
		if json.Unmarshal([]byte(line), &event) == nil && event.Message == message {
			if event.Grant != wantGrant || event.Source != source || wantSource != source || len(source) != 64 || !slices.Equal(event.Grants, memberIDs) {
				t.Fatalf("unexpected union audit event: %s (want grant=%s source=%s)", line, wantGrant, wantSource)
			}
			count++
		}
	}
	if count != 1 {
		t.Fatalf("got %d %s events, want one", count, message)
	}
}

func TestAgentAWSVendUnionConflicts(t *testing.T) {
	for _, tc := range []struct {
		name    string
		a, b    awsCredentialsInput
		message string
	}{
		{"different roles", awsCredentialsInput{Target: awsFixed}, awsCredentialsInput{Target: awsOtherRole}, "different templates"},
		{"different templates for the same role", awsCredentialsInput{Target: awsFixed}, awsCredentialsInput{Target: awsSameRole}, "different templates"},
		{"fixed and agent IP", awsCredentialsInput{Target: awsBound, SourceIP: awsTestIPv4}, awsCredentialsInput{Target: awsFixed}, "different templates"},
		{"two IPs for one target", awsCredentialsInput{Target: awsBound, SourceIP: awsTestIPv6}, awsCredentialsInput{Target: awsBound, SourceIP: awsTestIPv4}, "source IP restrictions"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newAWSFixture(t, nil)
			f.grant(t, f.peer, tc.b.Target, tc.b.SourceIP, "5m")
			f.grant(t, f.peer, tc.a.Target, tc.a.SourceIP, "5m")
			p := controlProblem(t, f.vend(f.peer, "", ""), http.StatusConflict)
			if p.Code != errcode.AWSTargetRequired || !strings.Contains(p.Message, tc.message) ||
				!strings.Contains(p.Message, "BX_AWS_TARGET") ||
				!slices.Equal(p.Candidates, []awsCredentialsInput{tc.a, tc.b}) || f.callCount() != 0 {
				t.Fatalf("expected ordered conflict with selectors and no STS calls: %+v", p)
			}
			controlResult[aws.Credentials](t, f.vend(f.peer, tc.b.Target, tc.b.SourceIP), http.StatusOK)
		})
	}
}

func TestAgentAWSVendUnionPrefersRenewedGrant(t *testing.T) {
	f := newAWSFixture(t, nil)
	first, second := awsFixed+"@"+awsResource, awsFixed+"@"+awsResource+"-second"
	old := f.grant(t, f.peer, first, "", "10s")
	renewal := f.grant(t, f.peer, first, "", "5m")
	f.elapsed.Store(int64(9 * time.Second))
	exact := controlResult[aws.Credentials](t, f.vend(f.peer, first, ""), http.StatusOK)
	if again := controlResult[aws.Credentials](t, f.vend(f.peer, "", ""), http.StatusOK); !sameAWSCredentials(again, exact) || f.callCount() != 3 {
		t.Fatal("duplicate target did not reuse its preferred grant's exact credentials")
	}
	f.grant(t, f.peer, second, "", "5m")
	union := controlResult[aws.Credentials](t, f.vend(f.peer, "", ""), http.StatusOK)
	if !union.Expiration.After(*old.ExpiresAt) || union.Expiration.After(*renewal.ExpiresAt) {
		t.Fatal("union bound included the superseded member or exceeded the renewal deadline")
	}
	controlResult[releaseResult](t, control(f.m, t.Context(), f.peer, http.MethodPost, routeRelease,
		fmt.Sprintf(`{"grant_ids":[%q]}`, renewal.GrantID)), http.StatusOK)
	p := controlProblem(t, f.vend(f.peer, "", ""), http.StatusConflict)
	if p.Code != errcode.GrantExpiring || f.callCount() != 6 {
		t.Fatal("removing the preferred member did not restore the older member's bound")
	}
}

func TestAgentAWSVendUnionPackedPolicyLimit(t *testing.T) {
	var log bytes.Buffer
	f := newAuditedAWSFixture(t, nil, &log)
	attempts := make(chan string, 16)
	sts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts <- r.FormValue("SourceIdentity")
		w.Header().Set("Content-Type", "text/xml")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `<ErrorResponse><Error><Code>PackedPolicyTooLarge</Code><Message>private STS error</Message></Error></ErrorResponse>`)
	}))
	defer sts.Close()
	f.m.core.mu.Lock()
	cfg := f.m.core.cfg.AWS
	cfg.STSEndpointURL = sts.URL
	f.m.core.awsVendor = aws.NewVendor(cfg, f.m.core.log, f.now)
	f.m.core.mu.Unlock()
	a := f.grant(t, f.peer, awsFixed+"@"+awsResource, "", "5m")
	b := f.grant(t, f.peer, awsFixed+"@"+awsResource+"-second", "", "5m")
	for i := range 2 {
		rec := f.vend(f.peer, "", "")
		p := controlProblem(t, rec, http.StatusConflict)
		if p.Code != errcode.AWSPolicyTooLarge || rec.Header().Get("Retry-After") != "5" ||
			strings.Contains(rec.Body.String(), "private STS error") || len(attempts) != 1 {
			t.Fatalf("vend %d: unexpected packed size result, or backoff retried STS: %s", i, rec.Body.String())
		}
	}
	f.m.audit.wait()
	assertAWSUnionAudit(t, log.String(), aws.AuditCredentialsUnavailable, <-attempts, a.GrantID, b.GrantID)
}

func TestAgentAWSConflictBoundsChoices(t *testing.T) {
	var members []*grantState
	prefix := awsResource + strings.Repeat("a", grants.MaxTargetLength-len(awsFixed)-1-len(awsResource)-3)
	for i := 511; i >= 0; i-- {
		members = append(members, &grantState{awsLease: aws.NewLease(aws.Target{
			Template: awsFixed, Resource: fmt.Sprintf("%s%03d", prefix, i),
		}, "")})
	}
	rec := httptest.NewRecorder()
	writeAWSConflict(rec, errcode.AWSTargetRequired, "AWS grants use different templates.", members)
	var out struct {
		Error apiProblem `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || rec.Code != http.StatusConflict {
		t.Fatalf("cannot decode conflict response: status=%d err=%v", rec.Code, err)
	}
	p := out.Error
	if rec.Body.Len() > 256<<10 || len(p.Candidates) != 64 || p.OmittedCandidates != 448 ||
		!strings.HasSuffix(p.Candidates[0].Target, "000") || !strings.HasSuffix(p.Candidates[63].Target, "063") ||
		!strings.Contains(p.Message, "bx caps") {
		t.Fatalf("candidate list was not bounded: bytes=%d candidates=%d omitted=%d", rec.Body.Len(), len(p.Candidates), p.OmittedCandidates)
	}
}

func TestAgentAWSVendUnionPolicyLimit(t *testing.T) {
	f := newAWSFixture(t, nil)
	for i := range 5 {
		f.grant(t, f.peer, awsFixed+"@"+awsResource+strings.Repeat("a", 400)+strconv.Itoa(i), "", "5m")
	}
	p := controlProblem(t, f.vend(f.peer, "", ""), http.StatusConflict)
	if p.Code != errcode.AWSPolicyTooLarge || !strings.Contains(p.Message, "2,048") ||
		!strings.Contains(p.Message, "BX_AWS_TARGET") || len(p.Candidates) != 5 || f.callCount() != 0 {
		t.Fatalf("expected local policy size rejection: %+v", p)
	}
}

func TestAgentAWSVendUnionFencesMemberChanges(t *testing.T) {
	for _, change := range []string{"release", "add"} {
		t.Run(change, func(t *testing.T) {
			entered := make(chan struct{})
			unblock := make(chan struct{})
			releaseSTS := sync.OnceFunc(func() { close(unblock) })
			defer releaseSTS()
			f := newAWSFixture(t, func(r *http.Request, call stsfake.Call) bool {
				if call.Form.Get("Action") == "GetScopedCredentials" && call.Form.Has("DurationSeconds") {
					close(entered)
					select {
					case <-unblock:
					case <-r.Context().Done():
					}
				}
				return true
			})
			first := f.requestGrant(t, f.peer, awsFixed+"@"+awsResource, "", "5m", true)
			second := f.requestGrant(t, f.peer, awsFixed+"@"+awsResource+"-second", "", "5m", true)
			f.elapsed.Add(int64(time.Minute))
			done := make(chan *httptest.ResponseRecorder, 1)
			go func() { done <- f.vend(f.peer, "", "") }()
			select {
			case <-entered:
			case <-time.After(5 * time.Second):
				t.Fatal("vend did not reach final scope-down")
			}
			if change == "release" {
				controlResult[releaseResult](t, control(f.m, t.Context(), f.peer, http.MethodPost, routeRelease,
					fmt.Sprintf(`{"grant_ids":[%q]}`, second.GrantID)), http.StatusOK)
			} else {
				f.grant(t, f.peer, awsFixed+"@"+awsResource+"-third", "", "5m")
			}
			releaseSTS()
			select {
			case res := <-done:
				if p := controlProblem(t, res, http.StatusConflict); p.Code != errcode.AccessChanged || strings.Contains(res.Body.String(), "scoped-") {
					t.Fatalf("membership change did not fence delivery: %+v", p)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("fenced vend did not return")
			}
			f.assertGrantExpiry(t, first.GrantID, *first.ExpiresAt)
		})
	}
}

func TestAgentAWSVendLeafAndEnrollmentCacheBound(t *testing.T) {
	f := newAWSFixture(t, nil)
	held := f.grant(t, f.peer, awsFixed, "", "never")
	older := f.peer.TLS.PeerCertificates[0]
	f.elapsed.Store(int64(48*time.Hour - 4*time.Minute))
	renew := controlResult[enrollproto.RenewResponse](t,
		control(f.m, t.Context(), f.peer, http.MethodPost, enroll.RouteRenew, rotationBody(t)), http.StatusOK)
	leaf := enrolled.Certificate(t, renew.Certificate)
	if !renew.Renewed || !leaf.NotAfter.After(older.NotAfter) {
		t.Fatal("renewal did not produce a later deadline")
	}
	peer := f.peer.Clone(t.Context())
	tls := *f.peer.TLS
	tls.PeerCertificates = append(tls.PeerCertificates[:0:0], leaf)
	tls.VerifiedChains = append(tls.VerifiedChains[:0:0], append([]*x509.Certificate{leaf}, f.peer.TLS.VerifiedChains[0][1:]...))
	peer.TLS = &tls

	short := controlResult[aws.Credentials](t, f.vend(f.peer, awsFixed, ""), http.StatusOK)
	shortExpiry := f.assertChain(t, 1, held.GrantID, older.NotAfter)
	// Activate while the original grant is live. A narrower cached credential
	// remains safe to reuse until it expires.
	admitTestPeer(t, f.m, peer)
	f.elapsed.Add(int64(4 * time.Minute))
	long := controlResult[aws.Credentials](t, f.vend(peer, awsFixed, ""), http.StatusOK)
	longExpiry := f.assertChain(t, 2, held.GrantID, leaf.NotAfter)
	if short.AccessKeyID == long.AccessKeyID || !short.Expiration.Equal(shortExpiry) ||
		!long.Expiration.Equal(longExpiry) || !long.Expiration.After(short.Expiration) {
		t.Fatal("older leaf reused credentials with a wider policy deadline")
	}

	// A reload can lower the effective enrollment ceiling below both leaves.
	next := *f.m.Config()
	identity := *next.AgentIdentity
	next.AgentIdentity = &identity
	identity.MaxIdentityAge = config.Duration(48*time.Hour + time.Minute)
	if err := f.m.applyConfig(f.m.core, &next, nil); err != nil {
		t.Fatal(err)
	}
	end := f.start.Add(identity.MaxIdentityAge.Std()).Truncate(time.Second)
	result := controlResult[aws.Credentials](t, f.vend(peer, awsFixed, ""), http.StatusOK)
	expiry := f.assertChain(t, 3, held.GrantID, end)
	if !result.Expiration.Equal(expiry) || result.AccessKeyID == short.AccessKeyID {
		t.Fatal("shortened enrollment ceiling reused wider cached credentials")
	}
}

func TestAgentAWSVendFencesInFlightResult(t *testing.T) {
	for _, change := range []string{"release and replace", "reload backing", "reload preserves grant", "cutoff", "expiry", "lock", "UI revoke"} {
		t.Run(change, func(t *testing.T) {
			entered := make(chan struct{})
			unblock := make(chan struct{})
			var once sync.Once
			releaseSTS := sync.OnceFunc(func() { close(unblock) })
			f := newAWSFixture(t, func(r *http.Request, call stsfake.Call) bool {
				if call.Form.Get("Action") == "GetScopedCredentials" && call.Form.Has("DurationSeconds") {
					once.Do(func() { close(entered) })
					select {
					case <-unblock:
					case <-r.Context().Done():
						return false
					}
				}
				return true
			})
			defer releaseSTS()
			held := f.requestGrant(t, f.peer, awsFixed, "", "5m", change == "reload preserves grant")
			if change == "reload preserves grant" {
				f.elapsed.Store(int64(2 * time.Minute))
			}
			done := make(chan *httptest.ResponseRecorder, 1)
			go func() { done <- f.vend(f.peer, awsFixed, "") }()
			select {
			case <-entered:
			case <-time.After(5 * time.Second):
				t.Fatal("vend did not reach final scope-down")
			}

			next := *f.m.Config()
			var err error
			switch change {
			case "release and replace":
				controlResult[releaseResult](t, control(f.m, t.Context(), f.peer, http.MethodPost, routeRelease,
					fmt.Sprintf(`{"grant_ids":[%q]}`, held.GrantID)), http.StatusOK)
				if replacement := f.grant(t, f.peer, awsFixed, "", "5m"); replacement.GrantID == held.GrantID {
					t.Fatal("released grant was reused")
				}
			case "reload backing":
				next.AWS.Templates = maps.Clone(next.AWS.Templates)
				tmpl := next.AWS.Templates[awsFixed]
				tmpl.SourceIPs = []string{"93.184.216.0/25"}
				next.AWS.Templates[awsFixed] = tmpl
				err = f.m.applyConfig(f.m.core, &next, nil)
			case "reload preserves grant":
				identity := *next.AgentIdentity
				identity.MaxIdentityAge = config.Duration(24 * time.Hour)
				next.AgentIdentity = &identity
				err = f.m.applyConfig(f.m.core, &next, nil)
			case "cutoff":
				next.Clients = maps.Clone(next.Clients)
				client := next.Clients[enrolled.Client]
				cutoff := config.NewUTCTimestamp(f.now())
				client.IdentitiesNotBefore = cutoff
				next.Clients[enrolled.Client] = client
				err = f.m.applyConfig(f.m.core, &next, nil)
			case "expiry":
				f.elapsed.Store(int64(5 * time.Minute))
			case "lock":
				f.m.enrollment.Lock()
			case "UI revoke":
				identity := admitTestPeer(t, f.m, f.peer)
				sessionID := f.m.core.active[identity.ID()].id
				err = f.m.RevokeSession(t.Context(), sessionID, "approver-1", nil)
			}
			if err != nil {
				t.Fatal(err)
			}
			releaseSTS()
			select {
			case out := <-done:
				status, code := http.StatusConflict, "access_changed"
				switch change {
				case "cutoff":
					status, code = http.StatusForbidden, "identity_inactive"
				case "lock":
					status, code = http.StatusServiceUnavailable, "locked"
				}
				if p := controlProblem(t, out, status); p.Code.String() != code || strings.Contains(out.Body.String(), "scoped-") {
					t.Fatalf("late vend was not fenced: %+v", p)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("fenced vend did not return")
			}
			if change == "reload preserves grant" {
				f.assertGrantExpiry(t, held.GrantID, *held.ExpiresAt)
			}
			if change == "release and replace" || change == "reload preserves grant" {
				res := controlResult[aws.Credentials](t, f.vend(f.peer, awsFixed, ""), http.StatusOK)
				if res.AccessKeyID != stsfake.VendCredentials(2, "scoped").AccessKeyID {
					t.Fatal("fenced result entered the cache")
				}
			}
		})
	}
}

func TestAgentAWSVendConcurrentCacheMiss(t *testing.T) {
	f := newAWSFixture(t, nil)
	held := f.grant(t, f.peer, awsFixed, "", "5m")
	const requests = 12
	responses := make(chan *httptest.ResponseRecorder, requests)
	for range requests {
		go func() { responses <- f.vend(f.peer, awsFixed, "") }()
	}
	for range requests {
		select {
		case rr := <-responses:
			res := controlResult[aws.Credentials](t, rr, http.StatusOK)
			if res.AccessKeyID != stsfake.VendCredentials(1, "scoped").AccessKeyID {
				t.Fatal("concurrent request did not share the refreshed credential")
			}
		case <-time.After(5 * time.Second):
			t.Fatal("concurrent vend did not return")
		}
	}
	f.assertChain(t, 1, held.GrantID, *held.ExpiresAt)
}

func TestAgentAWSVendRefreshesOnlyBackingGrant(t *testing.T) {
	f := newAWSFixture(t, nil)
	request := func(ip string) RequestPairResult {
		t.Helper()
		return f.requestGrant(t, f.peer, awsBound, ip, "2m", true)
	}
	backing := request(awsTestIPv4)
	request(awsTestIPv6)
	f.elapsed.Store(int64(90 * time.Second))
	res := controlResult[aws.Credentials](t, f.vend(f.peer, awsBound, awsTestIPv4), http.StatusOK)
	end := f.now().Add(2 * time.Minute).Truncate(time.Second)
	expiry := f.assertChain(t, 1, backing.GrantID, end)
	if !res.Expiration.Equal(expiry) {
		t.Fatal("vend did not refresh the backing sliding grant")
	}
	f.elapsed.Store(int64(2 * time.Minute))
	controlProblem(t, f.vend(f.peer, awsBound, awsTestIPv6), http.StatusForbidden)
	if again := controlResult[aws.Credentials](t, f.vend(f.peer, awsBound, awsTestIPv4), http.StatusOK); !sameAWSCredentials(again, res) {
		t.Fatal("expiry of the other IP affected the backing grant")
	}
	if f.callCount() != 3 {
		t.Fatal("expiry of the other IP caused another STS vend")
	}
}

func (f *awsFixture) assertGrantExpiry(t *testing.T, id string, end time.Time) {
	t.Helper()
	out := controlResult[CapabilitiesResult](t,
		control(f.m, t.Context(), f.peer, http.MethodGet, routeCapabilities, ""), http.StatusOK)
	for _, g := range out.LiveGrantTerms {
		if g.GrantID == id && g.ExpiresAt != nil && g.ExpiresAt.Equal(end) {
			return
		}
	}
	t.Fatal("live grant no longer has the original deadline")
}

func TestAgentAWSVendFailureAndBackoffDoNotRefreshGrant(t *testing.T) {
	f := newAWSFixture(t, func(_ *http.Request, _ stsfake.Call) bool { return false })
	held := f.requestGrant(t, f.peer, awsFixed, "", "2m", true)
	f.elapsed.Store(int64(110 * time.Second))
	for _, advance := range []time.Duration{0, time.Second} {
		f.elapsed.Add(int64(advance))
		out := f.vend(f.peer, awsFixed, "")
		p := controlProblem(t, out, http.StatusBadGateway)
		if p.Code != errcode.UpstreamUnavailable || out.Header().Get("Retry-After") == "" {
			t.Fatalf("want sanitized failure with backoff, got %+v", p)
		}
		f.assertGrantExpiry(t, held.GrantID, *held.ExpiresAt)
	}
	f.elapsed.Store(int64(2 * time.Minute))
	controlProblem(t, f.vend(f.peer, awsFixed, ""), http.StatusForbidden)
	if f.callCount() != 1 {
		t.Fatal("backed-off or expired vend called STS")
	}
}

func TestAgentAWSVendRejectsLateSTSExpiration(t *testing.T) {
	var f *awsFixture
	var delayed atomic.Bool
	ready := make(chan struct{})
	f = newAWSFixture(t, func(_ *http.Request, call stsfake.Call) bool {
		if call.Form.Get("Action") == "GetScopedCredentials" && call.Form.Has("DurationSeconds") && delayed.CompareAndSwap(false, true) {
			// Simulate STS taking longer than the duration headroom so the
			// child it signs would outlive the authority deadline.
			<-ready
			f.elapsed.Add(int64(7 * time.Second))
		}
		return true
	})
	close(ready)
	held := f.grant(t, f.peer, awsFixed, "", "2m")
	controlProblem(t, f.vend(f.peer, awsFixed, ""), http.StatusBadGateway)
	controlProblem(t, f.vend(f.peer, awsFixed, ""), http.StatusBadGateway)
	if f.callCount() != 3 {
		t.Fatal("out-of-bound child was cached or retried during backoff")
	}
	f.elapsed.Add(int64(5 * time.Second))
	out := controlResult[aws.Credentials](t, f.vend(f.peer, awsFixed, ""), http.StatusOK)
	end := f.assertChain(t, 2, held.GrantID, *held.ExpiresAt)
	if out.AccessKeyID != stsfake.VendCredentials(2, "scoped").AccessKeyID || !out.Expiration.Equal(end) {
		t.Fatal("retry did not return a newly issued credential with its actual expiration")
	}
}

func TestAgentAWSVendReportsExpiringGrantWithoutCallingSTS(t *testing.T) {
	f := newAWSFixture(t, nil)
	held := f.grant(t, f.peer, awsFixed, "", "5s")

	out := f.vend(f.peer, awsFixed, "")
	p := controlProblem(t, out, http.StatusConflict)
	if p.Code != errcode.GrantExpiring || !strings.Contains(p.Message, "longer grant") || out.Header().Get("Retry-After") != "" {
		t.Fatalf("want actionable lifetime error without retry delay, got %+v", p)
	}
	if f.callCount() != 0 {
		t.Fatal("expiring grant called STS")
	}
	f.m.audit.wait()
	for _, event := range f.m.log.Tail() {
		if event.Message == aws.AuditCredentialsUnavailable {
			t.Fatal("local lifetime rejection logged an upstream failure")
		}
	}
	f.assertGrantExpiry(t, held.GrantID, *held.ExpiresAt)
}

func TestAgentAWSVendKeepsCachedCredentialNearFixedDeadline(t *testing.T) {
	f := newAWSFixture(t, nil)
	held := f.grant(t, f.peer, awsFixed, "", "2m")
	out := controlResult[aws.Credentials](t, f.vend(f.peer, awsFixed, ""), http.StatusOK)
	f.assertChain(t, 1, held.GrantID, *held.ExpiresAt)
	f.elapsed.Store(int64(95 * time.Second))
	for range 2 {
		got := controlResult[aws.Credentials](t, f.vend(f.peer, awsFixed, ""), http.StatusOK)
		if !sameAWSCredentials(got, out) {
			t.Fatal("vend replaced a usable fixed-deadline credential")
		}
	}
	if f.callCount() != 3 {
		t.Fatal("vend refreshed inside a fixed deadline without extending the credential")
	}
}

func sameAWSCredentials(a, b aws.Credentials) bool {
	return a.AccessKeyID == b.AccessKeyID &&
		a.SecretAccessKey.Equal(b.SecretAccessKey) &&
		a.Token.Equal(b.Token) &&
		a.Expiration.Equal(b.Expiration)
}

type awsAuditBarrier struct {
	entered chan string
	unblock chan struct{}
}

func (a *awsAuditBarrier) Write(b []byte) (int, error) {
	event := string(b)
	if strings.Contains(event, `"msg":"`+aws.AuditCredentialsIssued+`"`) {
		a.entered <- event
		<-a.unblock
	}
	return len(b), nil
}

func TestAgentAWSVendWritesResponseBeforeIssuanceAudit(t *testing.T) {
	audit := &awsAuditBarrier{make(chan string, 1), make(chan struct{})}
	f := newAuditedAWSFixture(t, nil, audit)
	held := f.grant(t, f.peer, awsFixed, "", "2m")
	rec := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		defer close(done)
		f.serveVend(rec, f.peer, awsFixed, "")
	}()
	unblock := sync.OnceFunc(func() { close(audit.unblock) })
	defer unblock()
	select {
	case event := <-audit.entered:
		wantSource := "gateway-" + held.GrantID[:min(len(held.GrantID), 56)]
		if !strings.Contains(event, `"source_identity":"`+wantSource+`"`) {
			t.Fatalf("issuance audit did not contain SourceIdentity %q: %s", wantSource, event)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("vend did not reach its issuance audit")
	}
	if !rec.Flushed {
		t.Fatal("audit sink can block delivery after the final authority check")
	}
	controlResult[aws.Credentials](t, rec, http.StatusOK)
	f.elapsed.Store(int64(2 * time.Minute))
	unblock()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("handler did not return after audit sink unblocked")
	}
	controlProblem(t, f.vend(f.peer, awsFixed, ""), http.StatusForbidden)
}

func TestAgentAWSVendWithClockSkew(t *testing.T) {
	var skew atomic.Int64
	f := newAWSFixture(t, nil)
	sts := stsfake.NewServer(t, func() time.Time {
		return f.now().Add(time.Duration(skew.Load()))
	}, func(_ *http.Request, _ stsfake.Call) bool { return true })
	f.m.core.mu.Lock()
	cfg := f.m.core.cfg.AWS
	cfg.STSEndpointURL = sts.URL
	f.m.core.awsVendor = aws.NewVendor(cfg, f.m.core.log, f.now)
	f.m.core.mu.Unlock()

	// Baxter clock 15 seconds behind AWS: a 10-minute grant still vends.
	skew.Store(int64(15 * time.Second))
	short := f.grant(t, f.peer, awsFixed, "", "10m")
	creds := controlResult[aws.Credentials](t, f.vend(f.peer, awsFixed, ""), http.StatusOK)
	if creds.Expiration.After(*short.ExpiresAt) || !f.now().Add(15*time.Second).Before(creds.Expiration) {
		t.Fatalf("unexpected expiration %s for 10m grant ending %s with +15s skew", creds.Expiration, short.ExpiresAt)
	}

	// Baxter clock 2 minutes behind AWS on a 1-minute grant: unmeetable skew
	// returns 409 grant_expiring mentioning clock skew instead of 502.
	skew.Store(int64(2 * time.Minute))
	f.elapsed.Add(1)
	second, _ := enrolled.Request(t, f.m.AgentHandler(), enrolled.Origin, enrolled.Token)
	f.grant(t, second, awsFixed, "", "1m")
	p := controlProblem(t, f.vend(second, awsFixed, ""), http.StatusConflict)
	if p.Code != errcode.GrantExpiring || !strings.Contains(p.Message, "clock") {
		t.Fatalf("unmeetable skew response = %+v, want 409 grant_expiring naming clock skew", p)
	}
}
