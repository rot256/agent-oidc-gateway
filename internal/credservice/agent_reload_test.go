package credservice

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/rot256/agent-oidc-gateway/internal/aws"
	"github.com/rot256/agent-oidc-gateway/internal/config"
)

// A reload replaces the agent connection facts and the AWS credentials URIs
// for every caller, but certificates keep the idle timeout their session was
// created with, and capabilities(session_key) reports exactly that.
func TestAgentFactsApplyOnReloadAndCertificateLifetimeIsPerSession(t *testing.T) {
	_, caPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caBlock, err := ssh.MarshalPrivateKey(caPriv, "")
	if err != nil {
		t.Fatal(err)
	}
	cfg := testConfig()
	cfg.SSH.Addr = "127.0.0.1:2222"
	cfg.SSH.CAKey = string(pem.EncodeToMemory(caBlock))
	cfg.CredentialGroups = map[string][]string{"aws": {"aws:assume read"}}
	cfg.Access = map[string]*config.AccessEntry{"aws": {None: true}}
	cfg.AWS.Templates = map[string]aws.Template{"read": {RoleARN: "arn:aws:iam::123456789012:role/read", SessionPolicy: "{}"}}
	cfg.Agent = config.AgentConfig{
		HTTPSOrigin:    "https://gw-old.example:8443",
		SSHHost:        "gw-old.example",
		KnownHostsPath: "/etc/gateway/old_known_hosts",
		CACertPath:     "/etc/gateway/old-ca.crt",
	}
	mgr, core := reloadTestCore(t, cfg)
	ctx := context.Background()

	res, err := mgr.RequestAccess(ctx, RequestAccessInput{Client: "agent", Pairs: []PairInput{{Permission: "aws:assume", Target: "read"}}})
	if err != nil || res.SessionKey == "" {
		t.Fatalf("RequestAccess: %+v, %v", res, err)
	}

	caps, err := mgr.Capabilities(ctx, "agent", res.SessionKey)
	if err != nil {
		t.Fatal(err)
	}
	if caps.Agent == nil || caps.Agent.HTTPSOrigin != "https://gw-old.example:8443" || caps.Agent.SSHPort != 2222 ||
		caps.AWSTemplates[0].CredentialsURI != "https://gw-old.example:8443/aws/creds/read" {
		t.Fatalf("initial agent facts: %+v / %+v", caps.Agent, caps.AWSTemplates)
	}
	if caps.SSHCertificateLifetime != "1h0m0s" {
		t.Fatalf("initial certificate lifetime = %q", caps.SSHCertificateLifetime)
	}

	next := *cfg
	next.Agent = config.AgentConfig{
		HTTPSOrigin:    "https://gw-new.example",
		SSHHost:        "gw-new.example",
		SSHPort:        2200,
		KnownHostsPath: "/etc/gateway/new_known_hosts",
		CACertPath:     "/etc/gateway/new-ca.crt",
	}
	next.Lifetimes.SessionIdle = config.Duration(10 * time.Minute)
	if err := mgr.applyConfig(core, &next, nil); err != nil {
		t.Fatalf("reload with changed agent section: %v", err)
	}

	for name, key := range map[string]string{"with session": res.SessionKey, "without session": ""} {
		got, err := mgr.Capabilities(ctx, "agent", key)
		if err != nil {
			t.Fatal(err)
		}
		if got.Agent == nil || *got.Agent != (AgentCapability{
			HTTPSOrigin:    "https://gw-new.example",
			SSHHost:        "gw-new.example",
			SSHPort:        2200,
			KnownHostsPath: "/etc/gateway/new_known_hosts",
			CACertPath:     "/etc/gateway/new-ca.crt",
		}) {
			t.Errorf("%s: agent after reload = %+v", name, got.Agent)
		}
		if uri := got.AWSTemplates[0].CredentialsURI; uri != "https://gw-new.example/aws/creds/read" {
			t.Errorf("%s: credentials_uri after reload = %q", name, uri)
		}
	}

	// The existing session keeps the 60 minutes it was created with, and
	// that is what its next certificate gets; new sessions get the new value.
	withSession, _ := mgr.Capabilities(ctx, "agent", res.SessionKey)
	if withSession.SSHCertificateLifetime != "1h0m0s" {
		t.Errorf("session certificate lifetime after reload = %q, want its own 1h0m0s", withSession.SSHCertificateLifetime)
	}
	userPub, _, _ := ed25519.GenerateKey(rand.Reader)
	sshPub, err := ssh.NewPublicKey(userPub)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := mgr.IssueSSHCertificate(ctx, "agent", res.SessionKey, string(ssh.MarshalAuthorizedKey(sshPub)))
	if err != nil {
		t.Fatal(err)
	}
	if got := cert.ValidBefore.Sub(cert.ValidAfter); got != time.Hour {
		t.Errorf("issued certificate lifetime = %v, want the session's 1h", got)
	}
	noSession, _ := mgr.Capabilities(ctx, "agent", "")
	if noSession.SSHCertificateLifetime != "10m0s" {
		t.Errorf("certificate lifetime without session = %q, want the new 10m0s", noSession.SSHCertificateLifetime)
	}

	// Removing the section removes the facts and the URIs.
	cleared := next
	cleared.Agent = config.AgentConfig{}
	if err := mgr.applyConfig(core, &cleared, nil); err != nil {
		t.Fatal(err)
	}
	got, _ := mgr.Capabilities(ctx, "agent", "")
	if got.Agent != nil || got.AWSTemplates[0].CredentialsURI != "" {
		t.Errorf("agent facts survived removal: %+v / %+v", got.Agent, got.AWSTemplates)
	}
}
