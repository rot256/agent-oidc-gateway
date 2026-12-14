package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/cloudflare"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
	cffake "github.com/rot256/agent-oidc-gateway/internal/testfixture/cloudflare"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/examplegateway"
	"golang.org/x/crypto/ssh"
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
		RepoPolicies:     []gwclient.RepoPolicyCapability{{Repo: "acme/widgets"}},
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
		"signing_public_key: ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAtest\n",
		"git_signing_config: git config --global gpg.format ssh && git config --global user.signingKey gw:gateway\n",
		`git_signing_oneshot: gw git -c gpg.format=ssh -c user.signingKey=gw:gateway -c user.name='Jane Doe' -c user.email='jane@example.com' commit -S -m "..."`,
		"  github:contents:read=<owner>/<repo> (target: owner/name) - Read repo\n",
		"  ssh:<box>:<account>=<box> - Run a command\n",
		"  sign:commit (no target) - Sign git commits\n",
		"build1 accounts=deploy,ops ssh=build1+deploy@gw.example,build1+ops@gw.example host=127.0.0.1:2200",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("gw caps missing %q:\n%s", want, got)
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

	// Fake gw shim: expects `gw git ...`, replaces `user.signingKey=gw:gateway`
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
		"  if [ \"$arg\" = \"user.signingKey=gw:gateway\" ]; then\n" +
		"    set -- \"$@\" \"user.signingKey=" + keyPath + "\"\n" +
		"  else\n" +
		"    set -- \"$@\" \"$arg\"\n" +
		"  fi\n" +
		"  shift\n" +
		"done\n" +
		"exec \"" + gitBin + "\" \"$@\"\n"
	if err := os.WriteFile(filepath.Join(shimDir, "gw"), []byte(shimScript), 0o700); err != nil {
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

// Every permission in the real example gateway catalog must render a leading
// example pair built from configured resources that matches the row's
// permission, passes parseAddArgs and grants.ParsePair, and is accepted by
// gw add on the real fixture (never returning invalid_pairs).
func TestCapabilitiesRenderRealFixtureCatalogPassesGWAdd(t *testing.T) {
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
	if len(caps.Permissions) != 24 {
		t.Fatalf("real fixture catalog has %d permissions, want 24", len(caps.Permissions))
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

	// Concrete tokens printed on the unchanged example gateway come strictly
	// from targetless permissions or concrete (non-wildcard) standing/instant
	// rules; every one of them must pass gw add exactly as printed.
	wantConcrete := map[string]skillClaim{
		"sign:commit":  claimNeedsApproval,
		"gateway:logs": claimNeedsApproval,
		"token:raw":    claimStanding,
		"hcloud:read":  claimStanding,
		"aws:assume":   claimStanding,
	}
	// Every other permission has no concrete standing/instant rule on the
	// unchanged example gateway and must print a clearly marked <...>
	// placeholder.
	wantPlaceholder := map[string]string{
		"github:read":                "github:read=<owner>/<repo>",
		"github:contents:read":       "github:contents:read=<owner>/<repo>",
		"github:contents:write":      "github:contents:write=<owner>/<repo>@<branch>",
		"github:pull-requests:read":  "github:pull-requests:read=<owner>/<repo>",
		"github:pull-requests:write": "github:pull-requests:write=<owner>/<repo>",
		"github:issues:read":         "github:issues:read=<owner>/<repo>",
		"github:issues:write":        "github:issues:write=<owner>/<repo>",
		"github:actions:read":        "github:actions:read=<owner>/<repo>",
		"github:actions:write":       "github:actions:write=<owner>/<repo>",
		"token:use":                  "token:use=<secret>@https://<host>",
		"ssh:<box>:<account>":        "ssh:<box>:<account>=<box>",
		"hcloud:write":               "hcloud:write=<project>",
		"hcloud:dangerous":           "hcloud:dangerous=<project>",
		"hcloud:dns":                 "hcloud:dns=<project>/<zone>",
		"hetzner:storage:read":       "hetzner:storage:read=<project>",
		"hetzner:storage:write":      "hetzner:storage:write=<project>",
		"hetzner:storage:dangerous":  "hetzner:storage:dangerous=<project>",
		"cloudflare:dns-edit":        "cloudflare:dns-edit=<zone|account>",
		"cloudflare:workers":         "cloudflare:workers=<zone|account>",
	}

	for i, line := range rendered {
		row := caps.Permissions[i]
		tok, _, _ := strings.Cut(line, " ")
		if wantTok, isPlaceholder := wantPlaceholder[row.Permission]; isPlaceholder {
			if tok != wantTok {
				t.Fatalf("row %d (%s): leading token = %q, want placeholder %q (line: %q)", i, row.Permission, tok, wantTok, line)
			}
			continue
		}
		if tok == "" || strings.ContainsAny(tok, "<>") {
			t.Fatalf("row %d (%s): leading token %q is not a concrete example (line: %q)", i, row.Permission, tok, line)
		}

		cmd, msg, ok := parseAddArgs([]string{tok})
		if !ok || len(cmd.input.Pairs) != 1 {
			t.Fatalf("row %d (%s): parseAddArgs(%q) failed: ok=%t msg=%q pairs=%+v", i, row.Permission, tok, ok, msg, cmd.input.Pairs)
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
			t.Fatalf("row %d (%s): grants.ParsePair(%q, %q) from token %q failed: %v",
				i, row.Permission, pair.Permission, pair.Target, tok, err)
		}

		// Submit through the real gw add path on a fresh fixture gateway.
		fresh := newSkillGateway(t, exampleYAML, cf)
		outcome := fresh.add(t, cmd)
		if outcome.code == "invalid_pairs" {
			t.Fatalf("row %d (%s): gw add %q returned invalid_pairs: %s", i, row.Permission, tok, outcome.why)
		}
		want, ok := wantConcrete[row.Permission]
		if !ok {
			t.Fatalf("row %d (%s): unexpected row not in wantConcrete or wantPlaceholder", i, row.Permission)
		}
		if outcome.claim != want {
			t.Fatalf("row %d (%s): gw add %q got claim=%q (exit=%d code=%q why=%q), want %q",
				i, row.Permission, tok, outcome.claim, outcome.exit, outcome.code, outcome.why, want)
		}
	}

	// Spot-check concrete standing rows and scope-correct placeholders.
	for _, want := range []string{
		"  sign:commit (no target)",
		"  gateway:logs (no target)",
		"  token:raw=deploy-key ",
		"  hcloud:read=staging ",
		"  aws:assume=example-role ",
		"  ssh:<box>:<account>=<box> ",
		"  hcloud:dns=<project>/<zone> ",
		`  cloudflare:dns-edit=<zone|account> (target: zone name (e.g. example.com) or "account", depending on the scope)`,
		`  cloudflare:workers=<zone|account> (target: zone name (e.g. example.com) or "account", depending on the scope)`,
	} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("gw caps missing expected row %q:\n%s", want, out.String())
		}
	}
}

// Verify standing/instant concrete selection and placeholder fallbacks for
// Cloudflare scope wildcards (`cloudflare:* account`), absent zones, standing
// Cloudflare Workers, standing Hetzner DNS, and standing raw secrets when an
// alphabetically earlier denied raw secret (`aa-archive`) exists.
func TestCapabilitiesRenderDynamicRuleExamples(t *testing.T) {
	baseYAML := string(examplegateway.Filled(t, filepath.Join("..", "..")))
	cf := cffake.New(t, false)

	renderAndSubmit := func(t *testing.T, yamlText, wantPerm, wantTok string) skillOutcome {
		t.Helper()
		gw := newSkillGateway(t, []byte(yamlText), cf)
		res := gw.call(t, http.MethodGet, gwclient.RouteCapabilities, nil)
		if res.Code != http.StatusOK {
			t.Fatalf("GET capabilities: HTTP %d: %s", res.Code, res.Body)
		}
		var caps gwclient.CapabilitiesResponse
		if err := json.Unmarshal(res.Body.Bytes(), &caps); err != nil {
			t.Fatalf("decode capabilities: %v", err)
		}
		var out bytes.Buffer
		printCapabilities(&out, caps)
		var gotTok string
		for _, line := range strings.Split(out.String(), "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, wantPerm+"=") {
				gotTok, _, _ = strings.Cut(trimmed, " ")
				break
			}
		}
		if gotTok != wantTok {
			t.Fatalf("%s rendered token = %q, want %q\n%s", wantPerm, gotTok, wantTok, out.String())
		}
		if strings.ContainsAny(gotTok, "<>") {
			return skillOutcome{}
		}
		cmd, msg, ok := parseAddArgs([]string{gotTok})
		if !ok {
			t.Fatalf("parseAddArgs(%q) failed: %s", gotTok, msg)
		}
		return gw.add(t, cmd)
	}

	t.Run("wildcard cloudflare:* account prints placeholders for both scopes", func(t *testing.T) {
		modified := strings.Replace(baseYAML, `"cloudflare:workers account"`, `"cloudflare:* account"`, 1)
		if modified == baseYAML {
			t.Fatal("failed to patch cloudflare:workers rule in example YAML")
		}
		renderAndSubmit(t, modified, "cloudflare:dns-edit", "cloudflare:dns-edit=<zone|account>")
		renderAndSubmit(t, modified, "cloudflare:workers", "cloudflare:workers=<zone|account>")
	})

	t.Run("standing wildcard cloudflare:* account never leaks account onto dns-edit", func(t *testing.T) {
		modified := strings.Replace(baseYAML, `"cloudflare:workers account"`, `"cloudflare:* account"`, 1)
		if modified == baseYAML {
			t.Fatal("failed to patch cloudflare:workers rule")
		}
		standing := strings.Replace(modified, `cf-workers: ["user:alice", "user:bob"]`, `cf-workers: none`, 1)
		if standing == modified {
			t.Fatal("failed to make cf-workers standing")
		}
		renderAndSubmit(t, standing, "cloudflare:dns-edit", "cloudflare:dns-edit=<zone|account>")
		renderAndSubmit(t, standing, "cloudflare:workers", "cloudflare:workers=<zone|account>")
	})

	t.Run("absent cloudflare zone in policy prints placeholder", func(t *testing.T) {
		modified := strings.Replace(baseYAML, `"cloudflare:dns-edit example.com"`, `"cloudflare:dns-edit missing.example.org"`, 1)
		if modified == baseYAML {
			t.Fatal("failed to patch absent zone rule in example YAML")
		}
		renderAndSubmit(t, modified, "cloudflare:dns-edit", "cloudflare:dns-edit=<zone|account>")
	})

	t.Run("standing cloudflare workers prints account and passes gw add", func(t *testing.T) {
		modified := strings.Replace(baseYAML, `cf-workers: ["user:alice", "user:bob"]`, `cf-workers: none`, 1)
		if modified == baseYAML {
			t.Fatal("failed to make cf-workers standing")
		}
		out := renderAndSubmit(t, modified, "cloudflare:workers", "cloudflare:workers=account")
		if out.claim != claimStanding {
			t.Fatalf("cloudflare:workers=account got %+v, want standing", out)
		}
	})

	t.Run("standing hetzner DNS rule prod/example.org passes gw add", func(t *testing.T) {
		modified := strings.Replace(baseYAML,
			"- \"hcloud:read staging\"",
			"- \"hcloud:read staging\"\n    - \"hcloud:dns prod/example.org\"",
			1)
		if modified == baseYAML {
			t.Fatal("failed to patch standing hcloud:dns rule in example YAML")
		}
		out := renderAndSubmit(t, modified, "hcloud:dns", "hcloud:dns=prod/example.org")
		if out.claim != claimStanding {
			t.Fatalf("hcloud:dns=prod/example.org got %+v, want standing", out)
		}
	})

	t.Run("standing raw secret preferred over earlier denied aa-archive", func(t *testing.T) {
		modified := strings.Replace(baseYAML,
			"  deploy-key:\n",
			"  aa-archive:\n    raw: true\n    value: archive-secret-value\n  deploy-key:\n",
			1)
		if modified == baseYAML {
			t.Fatal("failed to add aa-archive raw secret in example YAML")
		}
		out := renderAndSubmit(t, modified, "token:raw", "token:raw=deploy-key")
		if out.claim != claimStanding {
			t.Fatalf("token:raw=deploy-key got %+v, want standing", out)
		}
	})
}

// When no resources are configured in caps, permissions fall back to clearly
// marked <...> placeholders rather than hard-coded fake names.
func TestCapabilitiesRenderUnconfiguredFallbacksUsePlaceholders(t *testing.T) {
	cf := &cloudflare.Capability{Scopes: []cloudflare.ScopeInfo{
		{Name: "dns-edit", Description: "Edit DNS records"},
	}}
	realCatalog := credservice.PermissionCapabilities(true, cf)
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
		Name:        "empty",
		Permissions: perms,
	})
	got := out.String()
	for _, want := range []string{
		"  github:contents:read=<owner>/<repo> ",
		"  github:contents:write=<owner>/<repo>@<branch> ",
		"  sign:commit (no target)",
		"  gateway:logs (no target)",
		"  token:use=<secret>@https://<host> ",
		"  token:raw=<secret> ",
		"  ssh:<box>:<account>=<box> ",
		"  hcloud:read=<project> ",
		"  hcloud:dns=<project>/<zone> ",
		"  aws:assume=<template> ",
		"  cloudflare:dns-edit=<zone|account> ",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("unconfigured caps missing %q:\n%s", want, got)
		}
	}
	for _, bad := range []string{"secret-name", "box1:deploy", "readonly", "=prod", "=example.com"} {
		if strings.Contains(got, bad) {
			t.Fatalf("unconfigured caps leaked hard-coded name %q:\n%s", bad, got)
		}
	}
}
