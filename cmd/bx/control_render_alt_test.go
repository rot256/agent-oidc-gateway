package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/cloudflare"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/errcode"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/grants/grantval"
	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
	cffake "github.com/rot256/agent-oidc-gateway/internal/testfixture/cloudflare"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/examplegateway"
	"golang.org/x/crypto/ssh"
)

// A refused pair with an allowed alternative prints the bx add command for
// the alternative, quoted for the shell.
func TestRejectedPairPrintsAlternative(t *testing.T) {
	var stderr bytes.Buffer
	printControlAPIError(&stderr, "bx add", &gwclient.RemoteAPIError{
		Status: 403, Code: errcode.PermissionDenied,
		Pairs: []gwclient.PairIssue{{
			Index: 0, Code: errcode.PermissionDenied, Message: "Bxtion policy does not allow this pair.",
			Suggestion:  "Ask the human for it, or request the alternative instead.",
			Alternative: &gwclient.GrantNeed{Permission: "github:contents:write", Target: "acme/app@agent/bob/*"},
		}, {
			Index: 1, Code: errcode.PermissionDenied, Message: "Bxtion policy does not allow this pair.",
			Alternative: &gwclient.GrantNeed{Permission: "github:contents:write", Target: "acme/app@bad..branch"},
		}},
	}, true)
	got := stderr.String()
	want := "  alternative: run: bx add 'github:contents:write=acme/app@agent/bob/*'\n"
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
		RepoPolicies:     []gwclient.RepoPolicyCapability{{Repo: "acme/widgets"}},
		Permissions: []gwclient.PermissionCapability{
			{Permission: "github:contents:read", TargetFormat: "owner/name", TargetKind: grantval.CapabilityTargetKindRequired, TargetSyntax: "<owner>/<repo>", Description: "Read repo"},
			{Permission: "ssh:<box>:<account>", TargetFormat: "<box>", TargetKind: grantval.CapabilityTargetKindRequired, TargetSyntax: "<box>", Description: "Run a command"},
			{Permission: "sign:commit", TargetFormat: `"" (empty)`, TargetKind: grantval.CapabilityTargetKindNone, TargetNote: "no target", Description: "Sign git commits"},
		},
		Boxes: []gwclient.BoxCapability{{
			Name:     "build1",
			Accounts: []string{"deploy", "ops"},
			Host:     "127.0.0.1:2200",
		}},
	})
	got := out.String()
	for _, want := range []string{
		"signing_public_key: ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAtest\n",
		"git_signing_config: git config --global gpg.format ssh && git config --global user.signingKey bx:bxtion\n",
		`git_signing_oneshot: bx git -c gpg.format=ssh -c user.signingKey=bx:bxtion -c user.name='Jane Doe' -c user.email='jane@example.com' commit -S -m "..."`,
		"  github:contents:read=<owner>/<repo> - Read repo\n",
		"  ssh:<box>:<account>=<box> - Run a command\n",
		"  sign:commit (no target) - Sign git commits\n",
		"build1 accounts=deploy,ops ssh=build1+deploy@gw.example,build1+ops@gw.example host=127.0.0.1:2200",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("bx caps missing %q:\n%s", want, got)
		}
	}

	// Suppress both git_signing_config and git_signing_oneshot when signing is
	// refused or unavailable, while keeping signing_public_key for verification.
	for _, tc := range []struct {
		name           string
		caps           gwclient.CapabilitiesResponse
		wantPublicKey  bool
		wantGlobalConf bool
	}{
		{
			name: "sign_commit_refused",
			caps: gwclient.CapabilitiesResponse{
				Name:              "dev",
				CommitIdentity:    &gwclient.CommitIdentityCapability{Name: "Jane Doe", Email: "jane@example.com"},
				SigningPublicKey:  "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAtest",
				SignCommitRefused: true,
			},
			wantPublicKey: true,
		},
		{
			name: "no_commit_identity",
			caps: gwclient.CapabilitiesResponse{
				Name:             "dev",
				SigningPublicKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAtest",
			},
			wantPublicKey: true,
		},
		{
			name: "empty_commit_identity",
			caps: gwclient.CapabilitiesResponse{
				Name:             "dev",
				CommitIdentity:   &gwclient.CommitIdentityCapability{Name: "", Email: "jane@example.com"},
				SigningPublicKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAtest",
			},
			wantPublicKey: true,
		},
		{
			name: "no_signing_key",
			caps: gwclient.CapabilitiesResponse{
				Name:           "dev",
				CommitIdentity: &gwclient.CommitIdentityCapability{Name: "Jane Doe", Email: "jane@example.com"},
			},
		},
		{
			name: "unsafe_bidi_in_identity",
			caps: gwclient.CapabilitiesResponse{
				Name:             "dev",
				CommitIdentity:   &gwclient.CommitIdentityCapability{Name: "Ada\u202eLovelace", Email: "ada@example.com"},
				SigningPublicKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAtest",
			},
			wantPublicKey:  true,
			wantGlobalConf: true,
		},
		{
			name: "line_separator_u2028",
			caps: gwclient.CapabilitiesResponse{
				Name:             "dev",
				CommitIdentity:   &gwclient.CommitIdentityCapability{Name: "Ada\u2028Lovelace", Email: "ada@example.com"},
				SigningPublicKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAtest",
			},
			wantPublicKey:  true,
			wantGlobalConf: true,
		},
		{
			name: "paragraph_separator_u2029",
			caps: gwclient.CapabilitiesResponse{
				Name:             "dev",
				CommitIdentity:   &gwclient.CommitIdentityCapability{Name: "Ada\u2029Lovelace", Email: "ada@example.com"},
				SigningPublicKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAtest",
			},
			wantPublicKey:  true,
			wantGlobalConf: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var b bytes.Buffer
			printCapabilities(&b, tc.caps)
			text := b.String()
			if strings.Contains(text, "git_signing_oneshot:") {
				t.Fatalf("unexpected git_signing_oneshot for %s:\n%s", tc.name, text)
			}
			if gotConf := strings.Contains(text, "git_signing_config:"); gotConf != tc.wantGlobalConf {
				t.Fatalf("git_signing_config present=%t, want %t for %s:\n%s", gotConf, tc.wantGlobalConf, tc.name, text)
			}
			if gotPub := strings.Contains(text, "signing_public_key:"); gotPub != tc.wantPublicKey {
				t.Fatalf("signing_public_key present=%t, want %t for %s:\n%s", gotPub, tc.wantPublicKey, tc.name, text)
			}
		})
	}
}

// Executing the printed git_signing_oneshot line through /bin/sh must pass the
// exact raw commit identity (including backslashes, single quotes, and U+00A0)
// through to git commit without display-escaping corruption.
func TestCapabilitiesSigningOneshotExecutesExactIdentity(t *testing.T) {
	gitBin, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git not found in PATH")
	}
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen not found in PATH")
	}

	root := t.TempDir()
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
	pubAuth := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))
	keyPath := filepath.Join(root, "signing_key")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}

	// Fake gw shim: expects `bx git ...`, replaces `user.signingKey=bx:bxtion`
	// with the local ed25519 key path, and execs the real git binary.
	shimDir := filepath.Join(root, "bin")
	if err := os.Mkdir(shimDir, 0o700); err != nil {
		t.Fatal(err)
	}
	// Use a POSIX sh loop (dash does not support bash's ${@/#.../...}).
	shimScript := "#!/bin/sh\n" +
		"set -eu\n" +
		"if [ \"$1\" != \"git\" ]; then echo \"unexpected subcommand: $1\" >&2; exit 2; fi\n" +
		"shift\n" +
		"for arg in \"$@\"; do\n" +
		"  if [ \"$arg\" = \"user.signingKey=bx:bxtion\" ]; then\n" +
		"    set -- \"$@\" \"user.signingKey=" + keyPath + "\"\n" +
		"  else\n" +
		"    set -- \"$@\" \"$arg\"\n" +
		"  fi\n" +
		"  shift\n" +
		"done\n" +
		"exec \"" + gitBin + "\" \"$@\"\n"
	if err := os.WriteFile(filepath.Join(shimDir, "bx"), []byte(shimScript), 0o700); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		label string
		name  string
		email string
	}{
		{"plain", "Fixture Owner", "owner@example.com"},
		{"single_quote", "Aoife O'Connor", "aoife@example.com"},
		{"backslash", `Example\Owner`, "backslash@example.com"},
		{"nbsp", "Ada\u00a0Lovelace", "ada@example.com"},
	}

	for _, tc := range cases {
		t.Run(tc.label, func(t *testing.T) {
			var out bytes.Buffer
			printCapabilities(&out, gwclient.CapabilitiesResponse{
				Name:             "dev",
				CommitIdentity:   &gwclient.CommitIdentityCapability{Name: tc.name, Email: tc.email},
				SigningPublicKey: pubAuth,
			})
			var recipe string
			for _, line := range strings.Split(out.String(), "\n") {
				if rest, ok := strings.CutPrefix(line, "git_signing_oneshot: "); ok {
					recipe = rest
					break
				}
			}
			if recipe == "" {
				t.Fatalf("git_signing_oneshot missing for %q:\n%s", tc.name, out.String())
			}

			repo := filepath.Join(root, "repo-"+tc.label)
			if err := os.Mkdir(repo, 0o700); err != nil {
				t.Fatal(err)
			}
			env := []string{
				"PATH=" + shimDir + ":" + os.Getenv("PATH"),
				"HOME=" + root,
				"GIT_CONFIG_NOSYSTEM=1",
				"LC_ALL=C.UTF-8",
			}
			runGit := func(args ...string) string {
				t.Helper()
				cmd := exec.Command(gitBin, args...)
				cmd.Dir = repo
				cmd.Env = env
				raw, err := cmd.CombinedOutput()
				if err != nil {
					t.Fatalf("git %v: %v\n%s", args, err, raw)
				}
				return string(raw)
			}
			runGit("init", "-q")
			runGit("config", "user.name", "Wrong Local User")
			runGit("config", "user.email", "wrong@example.invalid")
			if err := os.WriteFile(filepath.Join(repo, "f.txt"), []byte("hello\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			runGit("add", "f.txt")

			sh := exec.Command("/bin/sh", "-c", recipe)
			sh.Dir = repo
			sh.Env = env
			if raw, err := sh.CombinedOutput(); err != nil {
				t.Fatalf("/bin/sh -c %q failed: %v\n%s", recipe, err, raw)
			}

			gotIdent := runGit("log", "-1", "--format=%an%x00%ae%x00%cn%x00%ce")
			wantIdent := tc.name + "\x00" + tc.email + "\x00" + tc.name + "\x00" + tc.email + "\n"
			if gotIdent != wantIdent {
				t.Fatalf("commit identity = %q, want %q (recipe: %s)", gotIdent, wantIdent, recipe)
			}

			allowedSigners := filepath.Join(repo, "allowed_signers")
			if err := os.WriteFile(allowedSigners, []byte(tc.email+" "+pubAuth+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			runGit("-c", "gpg.format=ssh", "-c", "gpg.ssh.allowedSignersFile="+allowedSigners, "verify-commit", "HEAD")
		})
	}
}

// Every permission in the real example Bxtion catalog must render as either a
// bare targetless permission or `permission=<placeholder>` matching the grammar
// (never concrete example targets), and substituting valid values for the
// placeholders must pass parseAddArgs and grants.ParsePair.
func TestCapabilitiesRenderRealFixtureCatalogPlaceholdersAndSyntax(t *testing.T) {
	exampleYAML := examplegateway.Filled(t, filepath.Join("..", ".."))
	cf := cffake.New(t, false)
	gw := newSkillGateway(t, exampleYAML, cf)

	res := gw.call(t, http.MethodGet, gwclient.RouteCapabilities, nil)
	if res.Code != http.StatusOK {
		t.Fatalf("GET capabilities: HTTP %d: %s", res.Code, res.Body)
	}
	var caps gwclient.CapabilitiesResponse
	if err := json.Unmarshal(res.Body.Bytes(), &caps); err != nil {
		t.Fatalf("decode capabilities: %v", err)
	}
	var summary bytes.Buffer
	printCapabilitySummary(&summary, caps)
	if !strings.Contains(summary.String(), "github-read") || !strings.Contains(summary.String(), "standing:") ||
		strings.Contains(summary.String(), "permissions:") || strings.Contains(summary.String(), "GitHub:Token") {
		t.Fatalf("unexpected named capability summary:\n%s", summary.String())
	}

	var out bytes.Buffer
	printCapabilities(&out, caps)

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
	if len(rendered) != len(caps.Permissions) {
		t.Fatalf("rendered %d permission rows, want %d:\n%s", len(rendered), len(caps.Permissions), out.String())
	}

	wantSpec := map[string]string{
		"github:token":               "github:token",
		"github:contents:read":       "github:contents:read=<owner>/<repo>",
		"github:contents:write":      "github:contents:write=<owner>/<repo>@<branch-pattern>",
		"github:pull-requests:read":  "github:pull-requests:read=<owner>/<repo>",
		"github:pull-requests:write": "github:pull-requests:write=<owner>/<repo>",
		"github:issues:read":         "github:issues:read=<owner>/<repo>",
		"github:issues:write":        "github:issues:write=<owner>/<repo>",
		"github:actions:read":        "github:actions:read=<owner>/<repo>",
		"github:actions:write":       "github:actions:write=<owner>/<repo>",
		"github:projects:read":       "github:projects:read=<owner>/<project-number>",
		"github:projects:write":      "github:projects:write=<owner>/<project-number>",
		"sign:commit":                "sign:commit",
		"sign:tag":                   "sign:tag",
		"gateway:logs":               "gateway:logs",
		"token:use":                  "token:use=<secret>@https://<host>",
		"token:raw":                  "token:raw=<secret>",
		"token:redeem":               "token:redeem=bxref:stored/<stored-secret-id>",
		"token:delete":               "token:delete=bxref:stored/<stored-secret-id>",
		"ssh:<box>:<account>":        "ssh:<box>:<account>=<box>",
		"hcloud:read":                "hcloud:read=<project>",
		"hcloud:write":               "hcloud:write=<project>",
		"hcloud:dangerous":           "hcloud:dangerous=<project>",
		"hcloud:dns":                 "hcloud:dns=<project>/<zone>",
		"hetzner:storage:read":       "hetzner:storage:read=<project>",
		"hetzner:storage:write":      "hetzner:storage:write=<project>",
		"hetzner:storage:dangerous":  "hetzner:storage:dangerous=<project>",
		"aws:assume":                 "aws:assume=<template>",
		"cloudflare:dns-edit":        "cloudflare:dns-edit=<zone or account>",
		"cloudflare:workers":         "cloudflare:workers=<zone or account>",
	}

	if len(caps.Permissions) != len(wantSpec) {
		t.Fatalf("real fixture catalog has %d permissions, want %d", len(caps.Permissions), len(wantSpec))
	}

	extractSpec := func(line string) string {
		spec := line
		for _, sep := range []string{" (", " — ", " - "} {
			if idx := strings.Index(spec, sep); idx >= 0 {
				spec = spec[:idx]
			}
		}
		return spec
	}

	substitute := func(perm, spec string) string {
		cfVal := "example.com"
		if perm == "cloudflare:workers" {
			cfVal = "account"
		}
		secretVal := "deploy-key"
		if perm == "token:use" {
			secretVal = "example-api"
		}
		r := strings.NewReplacer(
			"<owner>", "acme",
			"<repo>", "widgets",
			"<project-number>", "7",
			"<branch-pattern>", "agent/worker/*",
			"<secret>", secretVal,
			"<stored-secret-id>", "0123456789abcdef0123456789abcdef",
			"<host>", "api.example.com",
			"<box>", "box1",
			"<account>", "agent",
			"<project>", "prod",
			"<zone>", "example.com",
			"<template>", "example-role",
			"<zone or account>", cfVal,
		)
		return r.Replace(spec)
	}

	for i, line := range rendered {
		row := caps.Permissions[i]
		spec := extractSpec(line)
		want, ok := wantSpec[row.Permission]
		if !ok {
			t.Fatalf("row %d (%s): unexpected permission not covered by wantSpec", i, row.Permission)
		}
		if spec != want {
			t.Fatalf("row %d (%s): rendered spec = %q, want %q (line: %q)", i, row.Permission, spec, want, line)
		}

		delete(wantSpec, row.Permission)
		if row.Permission == "github:token" && (!row.Dangerous || row.Label != "GitHub:Token" ||
			!strings.Contains(line, "GitHub:Token (Dangerous)")) {
			t.Fatalf("token catalog row lacks its danger label: %q, %+v", line, row)
		}

		// Targetless permissions are bare; all others must use permission=<...>
		// and be refused verbatim by parseAddArgs until placeholders are replaced.
		if row.TargetKind == grantval.CapabilityTargetKindNone {
			if strings.ContainsAny(spec, "=<>") {
				t.Fatalf("row %d (%s): targetless spec %q must be bare", i, row.Permission, spec)
			}
		} else {
			if !strings.Contains(spec, "=") || !strings.Contains(spec, "<") || !strings.Contains(spec, ">") {
				t.Fatalf("row %d (%s): spec %q must be permission=<placeholder>", i, row.Permission, spec)
			}
			if _, msg, ok := parseAddArgs([]string{spec}); ok || !strings.Contains(msg, "must be replaced with a real value") {
				t.Fatalf("row %d (%s): untouched spec %q must be refused by parseAddArgs: ok=%t msg=%q", i, row.Permission, spec, ok, msg)
			}
		}

		// Replacing placeholders with valid fixture values must pass
		// parseAddArgs and grants.ParsePair (syntax validation).
		filled := substitute(row.Permission, spec)
		if strings.ContainsAny(filled, "<>") {
			t.Fatalf("row %d (%s): unreplaced placeholder in %q", i, row.Permission, filled)
		}
		cmd, msg, ok := parseAddArgs([]string{filled})
		if !ok || len(cmd.input.Pairs) != 1 {
			t.Fatalf("row %d (%s): parseAddArgs(%q) failed: ok=%t msg=%q pairs=%+v", i, row.Permission, filled, ok, msg, cmd.input.Pairs)
		}
		pair := cmd.input.Pairs[0]
		if row.Permission == "ssh:<box>:<account>" {
			if !strings.HasPrefix(pair.Permission, "ssh:") {
				t.Fatalf("row %d (%s): parsed permission %q does not match ssh:<box>:<account>", i, row.Permission, pair.Permission)
			}
		} else if pair.Permission != row.Permission {
			t.Fatalf("row %d (%s): parsed permission %q != row permission %q", i, row.Permission, pair.Permission, row.Permission)
		}
		if _, err := grants.ParsePair(pair.Permission, pair.Target, nil); err != nil {
			t.Fatalf("row %d (%s): grants.ParsePair(%q, %q) from %q failed: %v",
				i, row.Permission, pair.Permission, pair.Target, filled, err)
		}
		// Validate token substitutions against the fixture's registered secrets
		// so a raw-only secret cannot silently substitute for token:use.
		switch row.Permission {
		case "token:use":
			secName, origin, ok := strings.Cut(pair.Target, "@")
			if !ok {
				t.Fatalf("row %d (token:use): expected <secret>@<origin>, got %q", i, pair.Target)
			}
			matched := false
			for _, sec := range caps.Secrets {
				if sec.Name == secName {
					for _, dst := range sec.Destinations {
						if dst == origin {
							matched = true
							break
						}
					}
				}
			}
			if !matched {
				t.Fatalf("row %d (token:use): %q is not a registered secret destination in fixture secrets %+v", i, pair.Target, caps.Secrets)
			}
		case "token:raw":
			matched := false
			for _, sec := range caps.Secrets {
				if sec.Name == pair.Target && sec.Raw {
					matched = true
					break
				}
			}
			if !matched {
				t.Fatalf("row %d (token:raw): %q is not a registered raw secret in fixture secrets %+v", i, pair.Target, caps.Secrets)
			}
		}
	}

	// Ensure Cloudflare rows retain their scope qualification without any
	// concrete example target, and that no concrete names or "e.g." examples
	// leak anywhere in permissions:.
	const wantCFScopeNote = `(target: zone name or "account", depending on the scope)`
	for _, perm := range []string{"cloudflare:dns-edit", "cloudflare:workers"} {
		wantPrefix := perm + "=<zone or account> " + wantCFScopeNote
		found := false
		for _, line := range rendered {
			if strings.HasPrefix(line, wantPrefix) {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("permissions section missing %q:\n%s", wantPrefix, strings.Join(rendered, "\n"))
		}
	}

	permBlock := strings.Join(rendered, "\n")
	for _, bad := range []string{
		"=acme/widgets", "=deploy-key", "=example-api", "=example-role",
		"=staging", "=prod", "=box1", "=example.com", "=account",
		"e.g.", "example.com",
	} {
		if strings.Contains(permBlock, bad) {
			t.Fatalf("permissions section leaked concrete target or example %q:\n%s", bad, permBlock)
		}
	}

	// Also confirm direct credservice.PermissionCapabilities renders the same
	// placeholder syntax with an empty CapabilitiesResponse.
	rawPerms := credservice.PermissionCapabilities(true, &cloudflare.Capability{
		Scopes: []cloudflare.ScopeInfo{{Name: "dns-edit", Description: "Edit DNS records"}},
	})
	var emptyOut bytes.Buffer
	conv := make([]gwclient.PermissionCapability, len(rawPerms))
	for i, row := range rawPerms {
		conv[i] = gwclient.PermissionCapability{
			Permission:     row.Permission,
			Description:    row.Description,
			TargetFormat:   row.TargetFormat,
			TargetKind:     row.TargetKind,
			TargetSyntax:   row.TargetSyntax,
			TargetNote:     row.TargetNote,
			TargetExamples: row.TargetExamples,
		}
	}
	printCapabilities(&emptyOut, gwclient.CapabilitiesResponse{Name: "empty", Permissions: conv})
	for _, want := range []string{
		"  github:contents:read=<owner>/<repo> ",
		"  github:contents:write=<owner>/<repo>@<branch-pattern> ",
		"  sign:commit (no target)",
		"  gateway:logs (no target)",
		"  token:use=<secret>@https://<host> ",
		"  token:raw=<secret> ",
		"  ssh:<box>:<account>=<box> ",
		"  hcloud:read=<project> ",
		"  hcloud:dns=<project>/<zone> ",
		"  aws:assume=<template> ",
		"  cloudflare:dns-edit=<zone or account> " + wantCFScopeNote,
	} {
		if !strings.Contains(emptyOut.String(), want) {
			t.Fatalf("empty caps missing %q:\n%s", want, emptyOut.String())
		}
	}
}

// bx add must refuse any pair that still contains an unfilled catalog
// placeholder token (even when other placeholders in the same pair are filled),
// exiting with usage status 2 before contacting Bxtion.
func TestAddRefusesCatalogPlaceholdersBeforeGateway(t *testing.T) {
	cases := []struct {
		name string
		args []string
		want string
	}{
		{name: "capability_name", args: []string{"<name>=OWNER/REPO"}, want: "<name>"},
		{name: "capability_name_bare", args: []string{"<name>"}, want: "<name>"},
		{name: "owner", args: []string{"github:contents:read=<owner>/widgets"}, want: "<owner>"},
		{name: "repo", args: []string{"github:contents:read=acme/<repo>"}, want: "<repo>"},
		{name: "project_number", args: []string{"github:projects:read=acme/<project-number>"}, want: "<project-number>"},
		{name: "stored_secret_id", args: []string{"token:redeem=bxref:stored/<stored-secret-id>"}, want: "<stored-secret-id>"},
		{name: "branch_pattern", args: []string{"github:contents:write=acme/widgets@<branch-pattern>"}, want: "<branch-pattern>"},
		{name: "branch_pattern_prefixed", args: []string{"github:contents:write=acme/widgets@agent/<branch-pattern>"}, want: "<branch-pattern>"},
		{name: "tag_pattern", args: []string{"github:contents:write=acme/widgets@tag:<tag-pattern>"}, want: "<tag-pattern>"},
		{name: "secret_token_use", args: []string{"token:use=<secret>@https://api.example.com"}, want: "<secret>"},
		{name: "secret_token_raw", args: []string{"token:raw=<secret>"}, want: "<secret>"},
		{name: "host", args: []string{"token:use=example-api@https://<host>"}, want: "<host>"},
		{name: "box_in_perm", args: []string{"ssh:<box>:agent=box1"}, want: "<box>"},
		{name: "account_in_perm", args: []string{"ssh:box1:<account>=box1"}, want: "<account>"},
		{name: "box_in_target", args: []string{"ssh:box1:agent=<box>"}, want: "<box>"},
		{name: "project", args: []string{"hcloud:read=<project>"}, want: "<project>"},
		{name: "project_in_dns", args: []string{"hcloud:dns=<project>/example.org"}, want: "<project>"},
		{name: "zone", args: []string{"hcloud:dns=staging/<zone>"}, want: "<zone>"},
		{name: "record_name", args: []string{"hcloud:dns=staging/example.org/<record-name>"}, want: "<record-name>"},
		{name: "label", args: []string{"hcloud:write=staging[<label>=dev]"}, want: "<label>"},
		{name: "value", args: []string{"hcloud:write=staging[env=<value>]"}, want: "<value>"},
		{name: "template", args: []string{"aws:assume=<template>"}, want: "<template>"},
		{name: "zone_or_account", args: []string{"cloudflare:dns-edit=<zone or account>"}, want: "<zone or account>"},
		{name: "target", args: []string{"custom:perm=<target>"}, want: "<target>"},
		{name: "second_pair", args: []string{"sign:commit", "github:contents:write=acme/widgets@<branch-pattern>"}, want: "<branch-pattern>"},
	}

	covered := make(map[string]bool, len(cases))
	for _, tc := range cases {
		covered[tc.want] = true
	}
	for _, tok := range catalogPlaceholderTokens {
		if !covered[tok] {
			t.Fatalf("catalogPlaceholderTokens entry %q has no test case", tok)
		}
	}

	var gwHits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gwHits.Add(1)
		http.Error(w, "unexpected Bxtion contact", http.StatusInternalServerError)
	}))
	defer srv.Close()

	var ipHits atomic.Int64
	workDir := t.TempDir()
	env := map[string]string{
		"BX_ORIGIN": srv.URL,
	}

	makeOpts := func(stdin *strings.Reader, stdout, stderr *bytes.Buffer) cliOptions {
		opts := cliOptions{
			cwd: workDir,
			getenv: func(k string) string {
				return env[k]
			},
			lookupEnv: func(k string) (string, bool) {
				v, ok := env[k]
				return v, ok
			},
			stdout: stdout,
			stderr: stderr,
			nowFn:  time.Now,
			resolveAutoIP: func(context.Context, gwclient.GetenvFunc) (string, error) {
				ipHits.Add(1)
				return "203.0.113.10", nil
			},
		}
		if stdin != nil {
			opts.stdin = stdin
		}
		return opts
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			wantMsg := "placeholder " + tc.want + " must be replaced with a real value"
			wantStderr := "bx add: " + wantMsg + "\n"

			// 1. Positional parseAddArgs + runAdd.
			_, msg, ok := parseAddArgs(tc.args)
			if ok || msg != wantMsg {
				t.Fatalf("parseAddArgs(%v) = (ok=%t, msg=%q), want (false, %q)", tc.args, ok, msg, wantMsg)
			}

			var stdout, stderr bytes.Buffer
			code := runAdd(context.Background(), tc.args, makeOpts(nil, &stdout, &stderr))
			if code != exitUsage || stdout.Len() != 0 || stderr.String() != wantStderr {
				t.Fatalf("positional runAdd(%v): code=%d stdout=%q stderr=%q, want code=%d stderr=%q",
					tc.args, code, stdout.String(), stderr.String(), exitUsage, wantStderr)
			}

			// Build equivalent JSON payload for --json - and --json <file>.
			jsonPairs, err := parsePositionalPairs(tc.args)
			if err != nil {
				t.Fatalf("parsePositionalPairs(%v): %v", tc.args, err)
			}
			payload, err := json.Marshal(gwclient.RequestSubmissionInput{Pairs: jsonPairs})
			if err != nil {
				t.Fatalf("marshal JSON payload: %v", err)
			}

			// 2. --json - (stdin).
			stdout.Reset()
			stderr.Reset()
			code = runAdd(context.Background(), []string{"--json", "-"}, makeOpts(strings.NewReader(string(payload)), &stdout, &stderr))
			if code != exitUsage || stdout.Len() != 0 || stderr.String() != wantStderr {
				t.Fatalf("--json - runAdd(%s): code=%d stdout=%q stderr=%q, want code=%d stderr=%q",
					payload, code, stdout.String(), stderr.String(), exitUsage, wantStderr)
			}

			// 3. --json <file>.
			jsonPath := filepath.Join(workDir, tc.name+".json")
			if err := os.WriteFile(jsonPath, payload, 0o600); err != nil {
				t.Fatalf("write %s: %v", jsonPath, err)
			}
			stdout.Reset()
			stderr.Reset()
			code = runAdd(context.Background(), []string{"--json", jsonPath}, makeOpts(nil, &stdout, &stderr))
			if code != exitUsage || stdout.Len() != 0 || stderr.String() != wantStderr {
				t.Fatalf("--json %s runAdd(%s): code=%d stdout=%q stderr=%q, want code=%d stderr=%q",
					jsonPath, payload, code, stdout.String(), stderr.String(), exitUsage, wantStderr)
			}
		})
	}

	if gwHits.Load() != 0 {
		t.Fatalf("Bxtion was contacted %d times for placeholder arguments, want 0", gwHits.Load())
	}
	if ipHits.Load() != 0 {
		t.Fatalf("auto source-IP lookup was called %d times for placeholder arguments, want 0", ipHits.Load())
	}
}

func TestFormatPermissionCapabilityUsesStructuredTargetFields(t *testing.T) {
	cases := []struct {
		name string
		perm gwclient.PermissionCapability
		want string
	}{
		{
			name: "none_with_note_ignores_misleading_target_format",
			perm: gwclient.PermissionCapability{
				Permission:   "sign:commit",
				Description:  "Sign commits",
				TargetFormat: "<wrong> (e.g. leak.example)",
				TargetKind:   grantval.CapabilityTargetKindNone,
				TargetNote:   "no target",
			},
			want: "sign:commit (no target) - Sign commits",
		},
		{
			name: "none_without_note_ignores_target_format",
			perm: gwclient.PermissionCapability{
				Permission:   "github:token",
				Label:        "GitHub:Token",
				Dangerous:    true,
				Description:  "Full token",
				TargetFormat: "anything with spaces <ignored>",
				TargetKind:   grantval.CapabilityTargetKindNone,
			},
			want: "github:token — GitHub:Token (Dangerous) - Full token",
		},
		{
			name: "required_uses_syntax_and_note_not_target_format_prose",
			perm: gwclient.PermissionCapability{
				Permission:     "custom:scope",
				Description:    "Custom access",
				TargetFormat:   `"" (empty) (e.g. secret.example.com)`,
				TargetKind:     grantval.CapabilityTargetKindRequired,
				TargetSyntax:   "<zone or account>",
				TargetNote:     `zone name or "account"`,
				TargetExamples: []string{"example.com", "account"},
			},
			want: `custom:scope=<zone or account> (target: zone name or "account") - Custom access`,
		},
		{
			name: "required_empty_syntax_defaults_to_target_placeholder",
			perm: gwclient.PermissionCapability{
				Permission:   "custom:other",
				Description:  "Other access",
				TargetFormat: `"" (empty)`,
				TargetKind:   grantval.CapabilityTargetKindRequired,
			},
			want: "custom:other=<target> - Other access",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := formatPermissionCapability(tc.perm); got != tc.want {
				t.Fatalf("formatPermissionCapability = %q, want %q", got, tc.want)
			}
		})
	}
}
