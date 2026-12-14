package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/cloudflare"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
)

// A refused pair with an allowed alternative prints the gw add command for
// the alternative, quoted for the shell.
func TestRejectedPairPrintsAlternative(t *testing.T) {
	var stderr bytes.Buffer
	printControlAPIError(&stderr, "gw add", &gwclient.RemoteAPIError{
		Status: 403, Code: "permission_denied",
		Pairs: []gwclient.PairIssue{{
			Index: 0, Code: "permission_denied", Message: "Gateway policy does not allow this pair.",
			Suggestion:  "Ask the human for it, or request the alternative instead.",
			Alternative: &gwclient.GrantNeed{Permission: "github:contents:write", Target: "acme/app@agent/bob/*"},
		}, {
			Index: 1, Code: "permission_denied", Message: "Gateway policy does not allow this pair.",
			Alternative: &gwclient.GrantNeed{Permission: "github:contents:write", Target: "acme/app@bad..branch"},
		}},
	}, true)
	got := stderr.String()
	want := "  alternative: run: gw add 'github:contents:write=acme/app@agent/bob/*'\n"
	if !strings.Contains(got, want) || strings.Count(got, "alternative:") != 1 {
		t.Fatalf("stderr:\n%s\nwant one %q", got, want)
	}
}

func TestCapabilitiesRenderBoxDestinationAndSigningOneshot(t *testing.T) {
	var out bytes.Buffer
	printCapabilities(&out, gwclient.CapabilitiesResponse{
		Name:             "dev",
		Client:           "test-agent",
		Agent:            &gwclient.AgentCapability{SSHHost: "gw.example", SSHPort: 2222},
		CommitIdentity:   &gwclient.CommitIdentityCapability{Name: "Jane Doe", Email: "jane@example.com"},
		SigningPublicKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAtest",
		Permissions: []gwclient.PermissionCapability{
			{Permission: "github:contents:read", TargetFormat: "owner/name", Description: "Read repo"},
			{Permission: "ssh:<box>:<account>", TargetFormat: "<box>", Description: "Run a command"},
			{Permission: "sign:commit", TargetFormat: `"" (empty)`, Description: "Sign git commits"},
		},
		Boxes: []gwclient.BoxCapability{{
			Name:     "build1",
			Accounts: []string{"deploy", "ops"},
			Host:     "127.0.0.1:2200",
		}},
	})
	got := out.String()
	for _, want := range []string{
		`git_signing_oneshot: gw git -c gpg.format=ssh -c user.signingKey=gw:gateway -c user.name='Jane Doe' -c user.email='jane@example.com' commit -S -m "..."`,
		"  github:contents:read=owner/name - Read repo\n",
		"  ssh:box1:deploy=box1 (syntax: ssh:<box>:<account>=<box>) - Run a command\n",
		"  sign:commit (no target) - Sign git commits\n",
		"build1 accounts=deploy,ops ssh=build1+deploy@gw.example,build1+ops@gw.example host=127.0.0.1:2200",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("gw caps missing %q:\n%s", want, got)
		}
	}

	// Do not print git_signing_oneshot when signing is refused or unavailable
	// (missing key or missing commit identity).
	for _, tc := range []struct {
		name string
		caps gwclient.CapabilitiesResponse
	}{
		{
			name: "sign_commit_refused",
			caps: gwclient.CapabilitiesResponse{
				Name:              "dev",
				CommitIdentity:    &gwclient.CommitIdentityCapability{Name: "Jane Doe", Email: "jane@example.com"},
				SigningPublicKey:  "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAtest",
				SignCommitRefused: true,
			},
		},
		{
			name: "no_commit_identity",
			caps: gwclient.CapabilitiesResponse{
				Name:             "dev",
				SigningPublicKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAtest",
			},
		},
		{
			name: "no_signing_key",
			caps: gwclient.CapabilitiesResponse{
				Name:           "dev",
				CommitIdentity: &gwclient.CommitIdentityCapability{Name: "Jane Doe", Email: "jane@example.com"},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var b bytes.Buffer
			printCapabilities(&b, tc.caps)
			if strings.Contains(b.String(), "git_signing_oneshot:") {
				t.Fatalf("unexpected git_signing_oneshot for %s:\n%s", tc.name, b.String())
			}
		})
	}
}

// Every permission in the real catalog must render a leading example pair
// usable verbatim as a single gw add argument through both parseAddArgs and
// grants.ParsePair.
func TestCapabilitiesRenderCatalogUsableWithParseAddArgsAndParsePair(t *testing.T) {
	cf := &cloudflare.Capability{Scopes: []cloudflare.ScopeInfo{
		{Name: "dns-edit", Description: "Edit DNS records"},
		{Name: "workers", Description: "Deploy Workers"},
	}}
	realCatalog := credservice.PermissionCapabilities(true, cf)
	if len(realCatalog) == 0 {
		t.Fatal("empty permission catalog")
	}

	perms := make([]gwclient.PermissionCapability, len(realCatalog))
	for i, row := range realCatalog {
		perms[i] = gwclient.PermissionCapability{
			Permission:   row.Permission,
			Description:  row.Description,
			TargetFormat: row.TargetFormat,
		}
	}

	var out bytes.Buffer
	printCapabilities(&out, gwclient.CapabilitiesResponse{
		Name:        "dev",
		Permissions: perms,
	})

	lines := strings.Split(out.String(), "\n")
	start := -1
	for i, line := range lines {
		if strings.HasPrefix(line, "permissions: ") {
			start = i + 1
			break
		}
	}
	if start < 0 {
		t.Fatalf("permissions section missing:\n%s", out.String())
	}

	var rendered []string
	for _, line := range lines[start:] {
		if !strings.HasPrefix(line, "  ") {
			break
		}
		rendered = append(rendered, strings.TrimSpace(line))
	}
	if len(rendered) != len(realCatalog) {
		t.Fatalf("rendered %d permission rows, want %d:\n%s", len(rendered), len(realCatalog), out.String())
	}

	for i, line := range rendered {
		tok, _, _ := strings.Cut(line, " ")
		if tok == "" || strings.ContainsAny(tok, "<>") {
			t.Fatalf("row %d (%s): leading token %q is not a concrete example (line: %q)", i, realCatalog[i].Permission, tok, line)
		}
		cmd, msg, ok := parseAddArgs([]string{tok})
		if !ok || len(cmd.input.Pairs) != 1 {
			t.Fatalf("row %d (%s): parseAddArgs(%q) failed: ok=%t msg=%q pairs=%+v", i, realCatalog[i].Permission, tok, ok, msg, cmd.input.Pairs)
		}
		if _, err := grants.ParsePair(cmd.input.Pairs[0].Permission, cmd.input.Pairs[0].Target, nil); err != nil {
			t.Fatalf("row %d (%s): grants.ParsePair(%q, %q) from token %q failed: %v",
				i, realCatalog[i].Permission, cmd.input.Pairs[0].Permission, cmd.input.Pairs[0].Target, tok, err)
		}
	}

	// Verify Cloudflare's concrete example and separated grammar explicitly.
	wantCF := `  cloudflare:dns-edit=example.com (target: zone name (e.g. example.com) or "account", depending on the scope) - Edit DNS records`
	if !strings.Contains(out.String(), wantCF) {
		t.Fatalf("missing expected Cloudflare catalog row %q:\n%s", wantCF, out.String())
	}

	// Verify additional alternative target forms documented in the catalog grammar
	// also round-trip through parseAddArgs and grants.ParsePair.
	for _, alt := range []string{
		"github:contents:write=owner/name@agent/dev/*",
		"github:contents:write=owner/name@tag:v* delete update",
		"token:use=mysecret@https://api.example.com:8443",
		"ssh:box1:deploy:exec=box1",
		"hcloud:write=prod[env=dev]",
		"hcloud:dns=prod/example.com/www",
		"aws:assume=readonly@arn:aws:s3:::example-bucket",
		"cloudflare:workers=account",
	} {
		cmd, msg, ok := parseAddArgs([]string{alt})
		if !ok || len(cmd.input.Pairs) != 1 {
			t.Fatalf("parseAddArgs(%q) failed: ok=%t msg=%q pairs=%+v", alt, ok, msg, cmd.input.Pairs)
		}
		if _, err := grants.ParsePair(cmd.input.Pairs[0].Permission, cmd.input.Pairs[0].Target, nil); err != nil {
			t.Fatalf("grants.ParsePair(%q, %q) failed: %v", cmd.input.Pairs[0].Permission, cmd.input.Pairs[0].Target, err)
		}
	}
}
