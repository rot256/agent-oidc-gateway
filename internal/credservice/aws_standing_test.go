package credservice

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/aws"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/errcode"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
)

// newStandingAWSFixture makes the fixture's AWS rules approval-free, so AWS
// is standing access.
func newStandingAWSFixture(t *testing.T, configure func(*config.Config)) *awsFixture {
	t.Helper()
	return newConfiguredAWSFixture(t, nil, io.Discard, func(cfg *config.Config) {
		cfg.Access["aws-auto"] = &config.AccessEntry{None: true}
		if configure != nil {
			configure(cfg)
		}
	})
}

func (f *awsFixture) lastPolicy(t *testing.T) string {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.calls) == 0 {
		t.Fatal("no STS call")
	}
	return f.calls[len(f.calls)-1].Form.Get("Policy")
}

func (f *awsFixture) storedSourceIP(t *testing.T) (string, bool) {
	t.Helper()
	identity, err := f.m.Admit(f.peer)
	if err != nil {
		t.Fatal(err)
	}
	c := f.m.core
	c.mu.Lock()
	defer c.mu.Unlock()
	st, ok := c.awsSourceIPs[identity.ID()]
	return st.ip, ok
}

// Standing AWS access with IP binding: the gateway asks for the source IP
// once, binds credentials to it, keeps it and replaces it only when gw
// reports another allowed address.
func TestStandingAWSBindsStoredSourceIP(t *testing.T) {
	f := newStandingAWSFixture(t, nil)
	if p := controlProblem(t, f.vend(f.peer, awsBound, ""), http.StatusBadRequest); p.Code != errcode.SourceIPRequired {
		t.Fatalf("standing AWS without a stored source IP: %+v", p)
	}
	if f.callCount() != 0 {
		t.Fatal("STS was called without a source IP")
	}
	first := controlResult[aws.Credentials](t, f.vend(f.peer, awsBound, awsTestIPv4), http.StatusOK)
	if policy := f.lastPolicy(t); !strings.Contains(policy, awsTestIPv4) {
		t.Fatalf("credentials not bound to the reported IP: %s", policy)
	}
	calls := f.callCount()
	if again := controlResult[aws.Credentials](t, f.vend(f.peer, awsBound, ""), http.StatusOK); !sameAWSCredentials(again, first) || f.callCount() != calls {
		t.Fatal("the stored source IP was not used")
	}
	if ip, ok := f.storedSourceIP(t); !ok || ip != awsTestIPv4 {
		t.Fatalf("stored source IP = %q, %t", ip, ok)
	}

	// An address the template does not allow is an ordinary refusal and
	// keeps the stored one.
	if p := controlProblem(t, f.vend(f.peer, awsBound, "1.1.1.1"), http.StatusBadRequest); p.Code != errcode.InvalidSourceIP {
		t.Fatalf("disallowed source IP: %+v", p)
	}
	if ip, _ := f.storedSourceIP(t); ip != awsTestIPv4 {
		t.Fatalf("a refused address replaced the stored one: %q", ip)
	}

	// A new allowed address replaces the stored one.
	const moved = "93.184.216.20"
	controlResult[aws.Credentials](t, f.vend(f.peer, awsBound, moved), http.StatusOK)
	if policy := f.lastPolicy(t); !strings.Contains(policy, moved) || strings.Contains(policy, awsTestIPv4) {
		t.Fatalf("credentials not bound to the new IP: %s", policy)
	}
	calls = f.callCount()
	controlResult[aws.Credentials](t, f.vend(f.peer, awsBound, ""), http.StatusOK)
	if ip, _ := f.storedSourceIP(t); ip != moved || f.callCount() != calls {
		t.Fatalf("stored source IP after change = %q", ip)
	}
}

// Without IP binding no source IP is involved: the gateway never asks, and
// a reported one is refused.
func TestStandingAWSWithoutBindingNeverAsks(t *testing.T) {
	f := newStandingAWSFixture(t, nil)
	controlResult[aws.Credentials](t, f.vend(f.peer, awsFixed, ""), http.StatusOK)
	if p := controlProblem(t, f.vend(f.peer, awsFixed, awsTestIPv4), http.StatusBadRequest); p.Code != errcode.InvalidSourceIP {
		t.Fatalf("source IP for a template without binding: %+v", p)
	}
	if _, ok := f.storedSourceIP(t); ok {
		t.Fatal("a source IP was stored without binding")
	}
}

// aws.source_ip: peer binds credentials to the mTLS peer address.
func TestStandingAWSPeerSourceIP(t *testing.T) {
	f := newStandingAWSFixture(t, func(cfg *config.Config) { cfg.AWS.SourceIP = aws.SourceIPPeer })
	vendFrom := func(remote string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, enrolled.Origin+routeAWSCredentials, strings.NewReader(fmt.Sprintf(`{"target":%q}`, awsBound)))
		r.TLS = f.peer.TLS
		r.RemoteAddr = remote
		w := httptest.NewRecorder()
		f.m.AgentHandler().ServeHTTP(w, r)
		return w
	}
	controlResult[aws.Credentials](t, vendFrom("93.184.216.50:4444"), http.StatusOK)
	if policy := f.lastPolicy(t); !strings.Contains(policy, "93.184.216.50") {
		t.Fatalf("credentials not bound to the peer address: %s", policy)
	}
	if p := controlProblem(t, vendFrom("8.8.8.8:4444"), http.StatusBadRequest); p.Code != errcode.InvalidSourceIP {
		t.Fatalf("peer address outside the template's source_ips: %+v", p)
	}
}

// With one approval-free AWS target, a request without a target uses it.
func TestStandingAWSSingleTargetWithoutSelection(t *testing.T) {
	f := newStandingAWSFixture(t, func(cfg *config.Config) {
		cfg.CredentialGroups["aws-auto"] = []string{"aws:assume " + awsBound}
	})
	if p := controlProblem(t, f.vend(f.peer, "", ""), http.StatusBadRequest); p.Code != errcode.SourceIPRequired {
		t.Fatalf("targetless standing AWS: %+v", p)
	}
	controlResult[aws.Credentials](t, f.vend(f.peer, "", awsTestIPv4), http.StatusOK)
	controlResult[aws.Credentials](t, f.vend(f.peer, "", ""), http.StatusOK)
}

// The stored source IP ends with the identity.
func TestStandingAWSSourceIPEndsWithIdentity(t *testing.T) {
	f := newStandingAWSFixture(t, nil)
	controlResult[aws.Credentials](t, f.vend(f.peer, awsBound, awsTestIPv4), http.StatusOK)
	identity, err := f.m.Admit(f.peer)
	if err != nil {
		t.Fatal(err)
	}
	c := f.m.core
	c.mu.Lock()
	c.revokePrincipalLocked(identity.ID(), identity.peer, reasonRevokedByOwner, c.now().UTC())
	_, kept := c.awsSourceIPs[identity.ID()]
	c.mu.Unlock()
	if kept {
		t.Fatal("the source IP outlived the identity")
	}
}

func (f *awsFixture) vendFrom(remote, target, ip string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, enrolled.Origin+routeAWSCredentials, strings.NewReader(fmt.Sprintf(`{"target":%q,"source_ip":%q}`, target, ip)))
	r.TLS = f.peer.TLS
	r.RemoteAddr = remote
	w := httptest.NewRecorder()
	f.m.AgentHandler().ServeHTTP(w, r)
	return w
}

// With aws.source_ip: peer, every use binds to the current peer address,
// also without a target: records bound to an earlier address are replaced,
// an address the template refuses is refused, and addresses never pile up
// into a choice between IP variants of one target.
func TestStandingAWSPeerTargetlessFollowsPeer(t *testing.T) {
	f := newStandingAWSFixture(t, func(cfg *config.Config) {
		cfg.AWS.SourceIP = aws.SourceIPPeer
		cfg.CredentialGroups["aws-auto"] = []string{"aws:assume " + awsBound}
	})
	controlResult[aws.Credentials](t, f.vendFrom("93.184.216.50:4444", "", ""), http.StatusOK)
	if policy := f.lastPolicy(t); !strings.Contains(policy, "93.184.216.50") {
		t.Fatalf("credentials not bound to the peer: %s", policy)
	}
	controlResult[aws.Credentials](t, f.vendFrom("93.184.216.60:4444", "", ""), http.StatusOK)
	if policy := f.lastPolicy(t); !strings.Contains(policy, "93.184.216.60") || strings.Contains(policy, "93.184.216.50") {
		t.Fatalf("the moved peer got credentials bound to its old address: %s", policy)
	}
	calls := f.callCount()
	if p := controlProblem(t, f.vendFrom("8.8.8.8:4444", "", ""), http.StatusBadRequest); p.Code != errcode.InvalidSourceIP {
		t.Fatalf("peer outside source_ips: %+v", p)
	}
	if f.callCount() != calls {
		t.Fatal("STS was called for a refused peer address")
	}
	controlResult[aws.Credentials](t, f.vendFrom("93.184.216.60:4444", awsBound, ""), http.StatusOK)
	controlResult[aws.Credentials](t, f.vendFrom("93.184.216.60:4444", "", ""), http.StatusOK)
	controlResult[aws.Credentials](t, f.vendFrom("93.184.216.50:4444", awsBound, ""), http.StatusOK)
	controlResult[aws.Credentials](t, f.vendFrom("93.184.216.50:4444", "", ""), http.StatusOK)
	if policy := f.lastPolicy(t); !strings.Contains(policy, "93.184.216.50") || strings.Contains(policy, "93.184.216.60") {
		t.Fatalf("credentials not bound to the current peer: %s", policy)
	}
}

// Without a target, a reported address replaces the stored one and the
// combined records follow it; without one, the stored address is checked
// against each template on every use.
func TestStandingAWSTargetlessReportedSourceIP(t *testing.T) {
	f := newStandingAWSFixture(t, func(cfg *config.Config) {
		other := cfg.AWS.Templates[awsBound]
		other.RoleARN = "arn:aws:iam::123456789012:role/other"
		cfg.AWS.Templates["bound2"] = other
		cfg.CredentialGroups["aws-auto"] = []string{"aws:assume " + awsBound, "aws:assume bound2"}
	})
	for _, target := range []string{awsBound, "bound2"} {
		controlResult[aws.Credentials](t, f.vend(f.peer, target, awsTestIPv4), http.StatusOK)
	}
	const moved = "93.184.216.20"
	// The two templates cannot be combined, but the report is taken.
	if p := controlProblem(t, f.vend(f.peer, "", moved), http.StatusConflict); p.Code != errcode.AWSTargetRequired {
		t.Fatalf("targetless report: %+v", p)
	}
	if ip, _ := f.storedSourceIP(t); ip != moved {
		t.Fatalf("stored source IP after a targetless report = %q", ip)
	}
	for _, target := range []string{awsBound, "bound2"} {
		controlResult[aws.Credentials](t, f.vend(f.peer, target, ""), http.StatusOK)
		if policy := f.lastPolicy(t); !strings.Contains(policy, moved) || strings.Contains(policy, awsTestIPv4) {
			t.Fatalf("%s not bound to the reported address: %s", target, policy)
		}
	}
	if p := controlProblem(t, f.vend(f.peer, "", "1.1.1.1"), http.StatusBadRequest); p.Code != errcode.InvalidSourceIP {
		t.Fatalf("disallowed targetless report: %+v", p)
	}
	if ip, _ := f.storedSourceIP(t); ip != moved {
		t.Fatalf("a refused targetless report replaced the stored address: %q", ip)
	}
}

// A single standing target used without a target follows a reported
// address like a targeted use.
func TestStandingAWSTargetlessRecordFollowsReport(t *testing.T) {
	f := newStandingAWSFixture(t, func(cfg *config.Config) {
		cfg.CredentialGroups["aws-auto"] = []string{"aws:assume " + awsBound, "aws:assume " + awsFixed}
	})
	controlResult[aws.Credentials](t, f.vend(f.peer, awsBound, awsTestIPv4), http.StatusOK)
	const moved = "93.184.216.20"
	controlResult[aws.Credentials](t, f.vend(f.peer, "", moved), http.StatusOK)
	if policy := f.lastPolicy(t); !strings.Contains(policy, moved) || strings.Contains(policy, awsTestIPv4) {
		t.Fatalf("targetless credentials not bound to the reported address: %s", policy)
	}
	calls := f.callCount()
	controlResult[aws.Credentials](t, f.vend(f.peer, "", ""), http.StatusOK)
	if f.callCount() != calls {
		t.Fatal("the rebound record was not reused")
	}
}

// The response names the address gw reported that standing credentials are
// bound to, and nothing for credentials bound to no reported address.
func TestStandingAWSResponseNamesReportedSourceIP(t *testing.T) {
	f := newStandingAWSFixture(t, nil)
	if got := controlResult[aws.Credentials](t, f.vend(f.peer, awsBound, awsTestIPv4), http.StatusOK); got.ReportedSourceIP != awsTestIPv4 {
		t.Fatalf("bound standing credentials: ReportedSourceIP = %q", got.ReportedSourceIP)
	}
	if got := controlResult[aws.Credentials](t, f.vend(f.peer, awsBound, ""), http.StatusOK); got.ReportedSourceIP != awsTestIPv4 {
		t.Fatalf("stored address: ReportedSourceIP = %q", got.ReportedSourceIP)
	}
	if got := controlResult[aws.Credentials](t, f.vend(f.peer, awsFixed, ""), http.StatusOK); got.ReportedSourceIP != "" {
		t.Fatalf("unbound credentials: ReportedSourceIP = %q", got.ReportedSourceIP)
	}
	peer := newStandingAWSFixture(t, func(cfg *config.Config) { cfg.AWS.SourceIP = aws.SourceIPPeer })
	if got := controlResult[aws.Credentials](t, peer.vendFrom("93.184.216.50:4444", awsBound, ""), http.StatusOK); got.ReportedSourceIP != "" {
		t.Fatalf("peer-bound credentials: ReportedSourceIP = %q", got.ReportedSourceIP)
	}
	granted := newAWSFixture(t, nil)
	granted.grant(t, granted.peer, awsBound, awsTestIPv4, "5m")
	if got := controlResult[aws.Credentials](t, granted.vend(granted.peer, awsBound, awsTestIPv4), http.StatusOK); got.ReportedSourceIP != "" {
		t.Fatalf("grant credentials: ReportedSourceIP = %q", got.ReportedSourceIP)
	}
}

// With nothing standing or granted for a target that binds the source IP,
// the refusal is the missing grant: gw is not asked for an address first.
func TestAWSMissingGrantDoesNotAskForSourceIP(t *testing.T) {
	f := newAWSFixture(t, nil)
	p := controlProblem(t, f.vend(f.peer, awsBound, ""), http.StatusForbidden)
	if p.Code != errcode.GrantMissing || len(p.Need) != 1 || p.Need[0] != (GrantNeed{Permission: aws.Permission, Target: awsBound}) {
		t.Fatalf("missing grant for an IP-binding template: %+v", p)
	}
}
