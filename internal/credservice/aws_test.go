package credservice

import (
	"crypto/x509"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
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
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	stsfake "github.com/rot256/agent-oidc-gateway/internal/testfixture/sts"
)

const (
	awsFixed       = "fixed"
	awsBound       = "bound"
	awsResource    = "arn:aws:s3:::example-bucket/object"
	awsTestPolicy  = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject","sts:GetScopedCredentials"],"Resource":"*"}]}`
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
	f := &awsFixture{start: time.Now().UTC().Truncate(time.Second).Add(350 * time.Millisecond)}
	sts := stsfake.NewServer(t, f.now, func(r *http.Request, call stsfake.Call) bool {
		f.mu.Lock()
		f.calls = append(f.calls, call)
		f.mu.Unlock()
		return before == nil || before(r, call)
	})
	t.Setenv("AWS_ENDPOINT_URL_STS", sts.URL)
	cfg := enrolled.Config(t, concConfig(t), f.now())
	cfg.AgentIdentity.CertLifetime = config.Duration(48 * time.Hour)
	cfg.CredentialGroups["aws-auto"] = []string{"aws:assume " + awsFixed, "aws:assume " + awsBound}
	cfg.Access["aws-auto"] = &config.AccessEntry{None: true}
	template := aws.Template{
		RoleARN: awsTestRoleARN, SessionPolicy: awsTestPolicy, ExternalID: "external-fixture",
		SourceIPs: []string{"93.184.216.0/24", "2606:2800:220::/48"}, AllowedRegions: []string{"us-east-1"},
	}
	cfg.AWS = aws.Config{
		Region: "us-east-1", AccessKeyID: "fixture-issuer-key", SecretAccessKey: "fixture-issuer-secret",
		Templates: map[string]aws.Template{awsFixed: template},
	}
	template.SourceIPFromAgent = true
	cfg.AWS.Templates[awsBound] = template
	var err error
	f.m, err = NewUnlocked(cfg, auditlog.New(audit, 50), WithClock(f.now))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.m.Close() })
	f.peer, _ = enrolled.Request(t, f.m.AgentHandler(), enrolled.Origin, enrolled.Token, "aws")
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
		parent.Form.Get("SourceIdentity") != "gateway-"+grantID || parent.Form.Get("RoleSessionName") != "grant-"+grantID[:58] {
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
	// In the fake both parent and base last 900s. The final request must
	// subtract five seconds from the tighter deadline before truncation.
	now := f.now()
	bound := end.Truncate(time.Second)
	if parentEnd := now.Add(900 * time.Second).Truncate(time.Second); parentEnd.Before(bound) {
		bound = parentEnd
	}
	seconds := int(bound.Add(-5*time.Second).Sub(now) / time.Second)
	if err != nil || duration != seconds || duration < 1 {
		t.Fatalf("final STS duration %d (%v), want %d", duration, err, seconds)
	}
	policy := grant.Form.Get("Policy")
	restrictions = append(restrictions, `"DateGreaterThanEquals":{"aws:CurrentTime":["`+end.UTC().Format(time.RFC3339)+`"]}`,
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

func TestAgentAWSVendExactTargetAndIP(t *testing.T) {
	f := newAWSFixture(t, nil)
	ctx := t.Context()
	p := controlProblem(t, control(f.m, ctx, nil, http.MethodPost, routeAWSCredentials, `{"target":"fixed"}`), http.StatusUnauthorized)
	if p.Code != "unauthorized" {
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

	unknown := controlProblem(t, f.vend(f.peer, "unknown-template", ""), http.StatusBadRequest)
	if unknown.Code != "invalid_target" || len(unknown.Need) != 0 {
		t.Fatalf("unknown template was treated as a requestable grant: %+v", unknown)
	}

	scoped := awsFixed + "@" + awsResource
	f.grant(t, f.peer, awsFixed, "", "never")
	if p := controlProblem(t, f.vend(f.peer, scoped, ""), http.StatusForbidden); p.Code != "grant_missing" ||
		len(p.Need) != 1 || p.Need[0] != (grantNeed{Permission: aws.Permission, Target: scoped}) {
		t.Fatalf("unscoped grant used for scoped target: %+v", p)
	}
	f.elapsed.Add(1)
	second, _ := enrolled.Request(t, f.m.AgentHandler(), enrolled.Origin, enrolled.Token, "second")
	otherGrant := f.grant(t, second, scoped, "", "5m")
	controlProblem(t, f.vend(second, awsFixed, ""), http.StatusForbidden)
	controlProblem(t, f.vend(second, scoped+"-sibling", ""), http.StatusForbidden)
	unexpectedIP := controlProblem(t, f.vend(second, scoped, awsTestIPv4), http.StatusBadRequest)
	if unexpectedIP.Code != "invalid_source_ip" || !strings.Contains(unexpectedIP.Message, "Omit source_ip") {
		t.Fatalf("unexpected source IP gave incorrect guidance: %+v", unexpectedIP)
	}

	exactGrant := f.grant(t, f.peer, scoped, "", "5m")
	boundGrant := f.grant(t, f.peer, awsBound, awsTestIPv6, "5m")
	v4Grant := f.grant(t, f.peer, awsBound, awsTestIPv4, "5m")
	if p := controlProblem(t, f.vend(f.peer, awsBound, "93.184.216.11"), http.StatusForbidden); p.Code != "grant_missing" ||
		len(p.Need) != 1 || p.Need[0].SourceIP != "93.184.216.11" {
		t.Fatalf("unexpected different IP result: %+v", p)
	}
	for _, ip := range []string{"", "1.1.1.1", "2606:2800:220::/48", "::ffff:93.184.216.10"} {
		controlProblem(t, f.vend(f.peer, awsBound, ip), http.StatusBadRequest)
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
		if res.AccessKeyID != want.AccessKeyID || res.SecretAccessKey != want.SecretAccessKey ||
			res.Token != want.SessionToken || !res.Expiration.Equal(expiry) {
			t.Fatalf("vend %d: wrong credential stage or expiry", i+1)
		}
		if again := controlResult[aws.Credentials](t, f.vend(tc.peer, tc.target, tc.ip), http.StatusOK); again != res {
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

func TestAgentAWSVendLeafAndEnrollmentCacheBound(t *testing.T) {
	f := newAWSFixture(t, nil)
	held := f.grant(t, f.peer, awsFixed, "", "never")
	older := f.peer.TLS.PeerCertificates[0]
	f.elapsed.Store(int64(48*time.Hour - 5*time.Minute))
	renew := controlResult[enroll.RenewResponse](t,
		control(f.m, t.Context(), f.peer, http.MethodPost, enroll.RouteRenew, `{}`), http.StatusOK)
	leaf := enrolled.Certificate(t, renew.Certificate)
	if !renew.Renewed || !leaf.NotAfter.After(older.NotAfter) {
		t.Fatal("renewal did not produce a later deadline")
	}
	peer := f.peer.Clone(t.Context())
	tls := *f.peer.TLS
	tls.PeerCertificates = append(tls.PeerCertificates[:0:0], leaf)
	tls.VerifiedChains = append(tls.VerifiedChains[:0:0], append([]*x509.Certificate{leaf}, f.peer.TLS.VerifiedChains[0][1:]...))
	peer.TLS = &tls

	long := controlResult[aws.Credentials](t, f.vend(peer, awsFixed, ""), http.StatusOK)
	longExpiry := f.assertChain(t, 1, held.GrantID, leaf.NotAfter)
	short := controlResult[aws.Credentials](t, f.vend(f.peer, awsFixed, ""), http.StatusOK)
	shortExpiry := f.assertChain(t, 2, held.GrantID, older.NotAfter)
	if short.AccessKeyID == long.AccessKeyID || !short.Expiration.Equal(shortExpiry) ||
		!long.Expiration.Equal(longExpiry) || !long.Expiration.After(short.Expiration) {
		t.Fatal("older leaf reused credentials with a wider policy deadline")
	}

	// A reload can lower the effective enrollment ceiling below both leaves.
	next := *f.m.Config()
	identity := *next.AgentIdentity
	next.AgentIdentity = &identity
	identity.MaxIdentityAge = config.Duration(48*time.Hour - 3*time.Minute)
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
				if p := controlProblem(t, out, status); p.Code != code || strings.Contains(out.Body.String(), "scoped-") {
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
		result := controlResult[submission](t, control(f.m, t.Context(), f.peer, http.MethodPost, routeRequests,
			fmt.Sprintf(`{"pairs":[{"permission":"aws:assume","target":%q,"source_ip":%q,"lifetime":"2m"}]}`,
				awsBound, ip)), http.StatusOK)
		if len(result.Pairs) != 1 || result.Pairs[0].Outcome != "new" {
			t.Fatal("expected a new sliding grant")
		}
		return result.Pairs[0]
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
	if again := controlResult[aws.Credentials](t, f.vend(f.peer, awsBound, awsTestIPv4), http.StatusOK); again != res {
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
		if p.Code != "upstream_unavailable" || out.Header().Get("Retry-After") == "" {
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
	if p.Code != "grant_expiring" || !strings.Contains(p.Message, "longer grant") || out.Header().Get("Retry-After") != "" {
		t.Fatalf("want actionable lifetime error without retry delay, got %+v", p)
	}
	if f.callCount() != 0 {
		t.Fatal("expiring grant called STS")
	}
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
		if got != out {
			t.Fatal("vend replaced a usable fixed-deadline credential")
		}
	}
	if f.callCount() != 3 {
		t.Fatal("vend refreshed inside a fixed deadline without extending the credential")
	}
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
		if !strings.Contains(event, `"source_identity":"gateway-`+held.GrantID+`"`) {
			t.Fatal("issuance audit did not contain the full SourceIdentity")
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
