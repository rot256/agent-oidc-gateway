package mcpserver

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"io"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"golang.org/x/crypto/ssh"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/aws"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/githubrepo"
)

func agentTestSession(t *testing.T, cfg *config.Config) *mcp.ClientSession {
	t.Helper()
	svc, err := credservice.NewUnlocked(cfg, auditlog.New(io.Discard, 50), credservice.WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = svc.Close() })
	ctx := t.Context()
	clientT, serverT := mcp.NewInMemoryTransports()
	ss, err := NewServer(svc, auditlog.New(io.Discard, 50)).Connect(ctx, serverT, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ss.Close() })
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "test-agent"}, nil).Connect(ctx, clientT, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	return cs
}

func callCapabilities(t *testing.T, cs *mcp.ClientSession, args map[string]any) (CapabilitiesOutput, string) {
	t.Helper()
	res, err := cs.CallTool(t.Context(), &mcp.CallToolParams{Name: "capabilities", Arguments: args})
	if err != nil || res.IsError {
		t.Fatalf("capabilities: %v, %+v", err, res)
	}
	raw, err := json.Marshal(res.StructuredContent)
	if err != nil {
		t.Fatal(err)
	}
	var out CapabilitiesOutput
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out, res.Content[0].(*mcp.TextContent).Text
}

func awsAgentConfig(t *testing.T) *config.Config {
	t.Helper()
	_, caPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caBlock, err := ssh.MarshalPrivateKey(caPriv, "")
	if err != nil {
		t.Fatal(err)
	}
	cfg := sampleConfig()
	cfg.SSH.Addr = "127.0.0.1:2222"
	cfg.SSH.CAKey = string(pem.EncodeToMemory(caBlock))
	cfg.AWS = aws.Config{
		Region: "us-east-1",
		Templates: map[string]aws.Template{
			"example-role": {
				RoleARN:        "arn:aws:iam::123456789012:role/example",
				SessionPolicy:  `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}`,
				AllowedRegions: []string{"us-east-1"},
			},
		},
	}
	return cfg
}

func TestCapabilitiesAgentConnectionFacts(t *testing.T) {
	cfg := awsAgentConfig(t)
	cfg.Agent = config.AgentConfig{
		HTTPSOrigin:    "https://gateway.internal:8443",
		SSHHost:        "gateway.internal",
		KnownHostsPath: "/etc/gateway/known_hosts",
		CACertPath:     "/etc/gateway/ca.crt",
	}
	cs := agentTestSession(t, cfg)

	out, text := callCapabilities(t, cs, map[string]any{})
	if out.Agent == nil {
		t.Fatalf("capabilities has no agent object:\n%s", text)
	}
	want := credservice.AgentCapability{
		HTTPSOrigin:    "https://gateway.internal:8443",
		SSHHost:        "gateway.internal",
		SSHPort:        2222, // defaults to the port of ssh.addr
		KnownHostsPath: "/etc/gateway/known_hosts",
		CACertPath:     "/etc/gateway/ca.crt",
	}
	if *out.Agent != want {
		t.Fatalf("agent = %+v, want %+v", *out.Agent, want)
	}
	if len(out.AWSTemplates) != 1 || out.AWSTemplates[0].CredentialsURI != "https://gateway.internal:8443/aws/creds/example-role" {
		t.Fatalf("aws_templates = %+v, want full credentials_uri", out.AWSTemplates)
	}
	if out.SSHCertificateLifetime != "1h0m0s" {
		t.Fatalf("ssh_certificate_lifetime = %q, want 1h0m0s", out.SSHCertificateLifetime)
	}
	if out.BranchPrefix != "" {
		t.Fatalf("branch_prefix = %q without a session key", out.BranchPrefix)
	}
	for _, w := range []string{
		"agent HTTPS origin: https://gateway.internal:8443",
		"SSH: host gateway.internal, port 2222",
		"SSH known_hosts file: /etc/gateway/known_hosts",
		"gateway CA certificate: /etc/gateway/ca.crt",
		"AWS_CONTAINER_CREDENTIALS_FULL_URI: https://gateway.internal:8443/aws/creds/example-role",
		"valid for 1h0m0s",
	} {
		if !strings.Contains(text, w) {
			t.Errorf("capabilities text missing %q:\n%s", w, text)
		}
	}

	// The AWS docs topic shows the full URI and CA guidance, never a bare path.
	docRes, err := cs.CallTool(t.Context(), &mcp.CallToolParams{Name: "docs", Arguments: map[string]any{"topic": "aws:example-role"}})
	if err != nil || docRes.IsError {
		t.Fatalf("docs aws:example-role: %v, %+v", err, docRes)
	}
	doc := docRes.Content[0].(*mcp.TextContent).Text
	for _, w := range []string{
		"Credentials URI",
		"'https://gateway.internal:8443/aws/creds/example-role'",
		"does not apply to that fetch",
		"Allowed Regions: `us-east-1`",
	} {
		if !strings.Contains(doc, w) {
			t.Errorf("aws docs missing %q:\n%s", w, doc)
		}
	}
}

func TestCapabilitiesAgentOmittedWhenNotConfigured(t *testing.T) {
	cs := agentTestSession(t, awsAgentConfig(t))
	out, text := callCapabilities(t, cs, map[string]any{})
	if out.Agent != nil {
		t.Fatalf("agent = %+v, want omitted", out.Agent)
	}
	if got := out.AWSTemplates[0].CredentialsURI; got != "" {
		t.Fatalf("credentials_uri = %q, want empty without agent.https_origin", got)
	}
	if strings.Contains(text, "Connection facts") || strings.Contains(text, "AWS_CONTAINER_CREDENTIALS_FULL_URI") {
		t.Fatalf("unexpected connection facts in text:\n%s", text)
	}

	// The raw JSON omits the key entirely.
	res, err := cs.CallTool(t.Context(), &mcp.CallToolParams{Name: "capabilities", Arguments: map[string]any{}})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(res.StructuredContent)
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	if _, ok := m["agent"]; ok {
		t.Fatalf("structured capabilities contains agent key: %s", raw)
	}

	// The AWS docs fall back to a placeholder URI and say why.
	docRes, err := cs.CallTool(t.Context(), &mcp.CallToolParams{Name: "docs", Arguments: map[string]any{"topic": "aws:example-role"}})
	if err != nil || docRes.IsError {
		t.Fatalf("docs: %v, %+v", err, docRes)
	}
	if doc := docRes.Content[0].(*mcp.TextContent).Text; !strings.Contains(doc, "https://<agent-origin>/aws/creds/example-role") {
		t.Fatalf("aws docs missing placeholder URI:\n%s", doc)
	}
}

func TestCapabilitiesBranchPrefixMatchesRequestAccess(t *testing.T) {
	cs := agentTestSession(t, sampleConfig())
	res, err := cs.CallTool(t.Context(), &mcp.CallToolParams{
		Name: "request_access",
		Arguments: map[string]any{"pairs": []map[string]any{
			{"permission": "github:read", "target": "acme/infra"},
		}},
	})
	if err != nil || res.IsError {
		t.Fatalf("request_access: %v, %+v", err, res)
	}
	raw, _ := json.Marshal(res.StructuredContent)
	var ra RequestAccessOutput
	if err := json.Unmarshal(raw, &ra); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(ra.BranchPrefix, "agent/") || !strings.HasSuffix(ra.BranchPrefix, "/") {
		t.Fatalf("request_access branch_prefix = %q", ra.BranchPrefix)
	}
	out, text := callCapabilities(t, cs, map[string]any{"session_key": ra.SessionKey})
	if out.SSHCertificateLifetime != "" || strings.Contains(text, "SSH certificates from ssh_certificate") {
		t.Fatalf("ssh_certificate_lifetime reported without an ssh section: %q\n%s", out.SSHCertificateLifetime, text)
	}
	if out.BranchPrefix != ra.BranchPrefix {
		t.Fatalf("capabilities branch_prefix = %q, want %q", out.BranchPrefix, ra.BranchPrefix)
	}
	if !strings.Contains(text, "Your Git branch prefix") || !strings.Contains(text, ra.BranchPrefix) {
		t.Fatalf("capabilities text missing branch prefix:\n%s", text)
	}
}

func TestAccessStatusAcceptsRequestIDAlias(t *testing.T) {
	cs := agentTestSession(t, sampleConfig())
	res, err := cs.CallTool(t.Context(), &mcp.CallToolParams{
		Name: "request_access",
		Arguments: map[string]any{"pairs": []map[string]any{
			{"permission": "github:write", "target": "acme/infra"},
		}},
	})
	if err != nil || res.IsError {
		t.Fatalf("request_access: %v, %+v", err, res)
	}
	raw, _ := json.Marshal(res.StructuredContent)
	var ra RequestAccessOutput
	if err := json.Unmarshal(raw, &ra); err != nil || ra.RequestID == "" {
		t.Fatalf("request_access output: %s, %v", raw, err)
	}

	status := func(args map[string]any) (*mcp.CallToolResult, AccessStatusOutput) {
		t.Helper()
		args["session_key"] = ra.SessionKey
		args["wait_seconds"] = 0
		r, err := cs.CallTool(t.Context(), &mcp.CallToolParams{Name: "access_status", Arguments: args})
		if err != nil {
			t.Fatalf("access_status %v: %v", args, err)
		}
		var out AccessStatusOutput
		if !r.IsError {
			b, _ := json.Marshal(r.StructuredContent)
			if err := json.Unmarshal(b, &out); err != nil {
				t.Fatal(err)
			}
		}
		return r, out
	}

	for name, args := range map[string]map[string]any{
		"request_id":        {"request_id": ra.RequestID},
		"request (legacy)":  {"request": ra.RequestID},
		"both, same value":  {"request": ra.RequestID, "request_id": ra.RequestID},
		"request_id padded": {"request_id": "  " + ra.RequestID + "  "},
	} {
		t.Run(name, func(t *testing.T) {
			r, out := status(args)
			if r.IsError {
				t.Fatalf("access_status failed: %+v", r.Content)
			}
			if out.Status != "pending" || out.Request != ra.RequestID || out.RequestID != ra.RequestID {
				t.Fatalf("access_status = %+v, want pending for %s with request and request_id set", out, ra.RequestID)
			}
		})
	}

	t.Run("conflicting values", func(t *testing.T) {
		r, _ := status(map[string]any{"request": ra.RequestID, "request_id": "req_other"})
		if !r.IsError || !strings.Contains(r.Content[0].(*mcp.TextContent).Text, "differ") {
			t.Fatalf("conflicting request and request_id: %+v", r)
		}
	})
	t.Run("neither", func(t *testing.T) {
		r, _ := status(map[string]any{})
		if !r.IsError || !strings.Contains(r.Content[0].(*mcp.TextContent).Text, "request_id is required") {
			t.Fatalf("missing request id: %+v", r)
		}
	})
}

func TestAccessStatusSchemaListsBothNames(t *testing.T) {
	cs := agentTestSession(t, sampleConfig())
	tools, err := cs.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range tools.Tools {
		if tool.Name != "access_status" {
			continue
		}
		b, _ := json.Marshal(tool.InputSchema)
		var schema struct {
			Properties map[string]json.RawMessage `json:"properties"`
			Required   []string                   `json:"required"`
		}
		if err := json.Unmarshal(b, &schema); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"request", "request_id", "session_key"} {
			if _, ok := schema.Properties[name]; !ok {
				t.Errorf("access_status schema missing property %q: %s", name, b)
			}
		}
		for _, req := range schema.Required {
			if req == "request" || req == "request_id" {
				t.Errorf("%q must not be individually required (either may be given): %s", req, b)
			}
		}
		return
	}
	t.Fatal("access_status tool not listed")
}

func signingTestKey(t *testing.T) (privatePEM, authorizedKey string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(block)), strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))
}

func TestCapabilitiesCommitIdentity(t *testing.T) {
	keyPEM, pub := signingTestKey(t)
	const name, email = "Gateway Agent", "agent@example.com"
	tests := []struct {
		name    string
		key     string
		id      githubpolicy.GitIdentity
		want    bool
		wantKey bool
	}{
		{"signing configured", keyPEM, githubpolicy.GitIdentity{Name: name, Email: email}, true, true},
		{"no signing key", "", githubpolicy.GitIdentity{Name: name, Email: email}, false, false},
		{"incomplete identity", keyPEM, githubpolicy.GitIdentity{Name: name}, false, true},
		{"unsignable identity", keyPEM, githubpolicy.GitIdentity{Name: name + " ", Email: email}, false, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := sampleConfig()
			cfg.Signing.Key = tc.key
			cfg.GitHub.Identity = tc.id
			cs := agentTestSession(t, cfg)

			// Shown without a session key, like the other non-secret deployment facts.
			out, text := callCapabilities(t, cs, map[string]any{})
			if !tc.want {
				if out.CommitIdentity != nil || strings.Contains(text, "Commit identity") {
					t.Fatalf("commit_identity present: %+v\n%s", out.CommitIdentity, text)
				}
			} else {
				if out.CommitIdentity == nil || out.CommitIdentity.Name != name || out.CommitIdentity.Email != email {
					t.Fatalf("commit_identity = %+v, want {%q %q}", out.CommitIdentity, name, email)
				}
				for _, w := range []string{"Commit identity", "name: " + name, "email: " + email} {
					if !strings.Contains(text, w) {
						t.Errorf("capabilities text missing %q:\n%s", w, text)
					}
				}
			}
			if tc.wantKey {
				if out.SigningPublicKey != pub || !strings.Contains(text, pub) {
					t.Fatalf("signing_public_key = %q, want %q", out.SigningPublicKey, pub)
				}
			} else if out.SigningPublicKey != "" {
				t.Fatalf("signing_public_key = %q without a signing key", out.SigningPublicKey)
			}
			if strings.Contains(text, "PRIVATE KEY") {
				t.Fatalf("capabilities text leaks a private key:\n%s", text)
			}
		})
	}
}

func TestCapabilitiesCommitIdentityJSONShape(t *testing.T) {
	keyPEM, _ := signingTestKey(t)
	cfg := sampleConfig()
	cfg.Signing.Key = keyPEM
	cfg.GitHub.Identity = githubpolicy.GitIdentity{Name: "Gateway Agent", Email: "agent@example.com"}
	cs := agentTestSession(t, cfg)
	res, err := cs.CallTool(t.Context(), &mcp.CallToolParams{Name: "capabilities", Arguments: map[string]any{}})
	if err != nil || res.IsError {
		t.Fatalf("capabilities: %v, %+v", err, res)
	}
	raw, err := json.Marshal(res.StructuredContent)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	var got map[string]string
	if err := json.Unmarshal(m["commit_identity"], &got); err != nil {
		t.Fatalf("commit_identity JSON = %s: %v", m["commit_identity"], err)
	}
	if len(got) != 2 || got["name"] != "Gateway Agent" || got["email"] != "agent@example.com" {
		t.Fatalf("commit_identity JSON = %s", m["commit_identity"])
	}
}
