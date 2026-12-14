package docs_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/docs"
)

func TestTopicsGWFirstAndNoRemovedCommands(t *testing.T) {
	topics := []string{
		"overview",
		"enrollment",
		"requests",
		"github",
		"git",
		"aws",
		"hcloud",
		"cloudflare",
		"raw",
		"tokenize",
		"ssh",
		"bearers",
		"run",
		"logs",
	}
	forbidden := []string{
		"gw env",
		"gw aws-ip",
		"gw ci-log",
		"gw use",
		"gw clone",
		"gw wire",
		"gw sign",
		"gw whoami",
		"gw request",
		"gw release",
		"mcp",
		"```yaml",
		"credential_groups:",
	}

	for _, name := range topics {
		raw, ok := docs.Topic(name)
		if !ok || len(raw) == 0 {
			t.Fatalf("Topic(%q) missing or empty", name)
		}
		text := string(raw)
		if !strings.HasPrefix(text, "# ") {
			t.Fatalf("Topic(%q) does not start with H1 heading", name)
		}
		gwIdx := strings.Index(text, "gw ")
		if gwIdx < 0 {
			t.Fatalf("Topic(%q) does not demonstrate gw CLI usage", name)
		}
		if httpIdx := strings.Index(text, "\n## HTTP"); httpIdx >= 0 && gwIdx > httpIdx {
			t.Fatalf("Topic(%q) mentions gw CLI after HTTP section (gw=%d http=%d)", name, gwIdx, httpIdx)
		}
		lower := strings.ToLower(text)
		for _, bad := range forbidden {
			if strings.Contains(lower, bad) {
				t.Fatalf("Topic(%q) contains removed or operator-only term %q", name, bad)
			}
		}
	}
}

func TestGitTopicCoversSigningSetupAndCaveats(t *testing.T) {
	raw, ok := docs.Topic("git")
	if !ok {
		t.Fatal("Topic(\"git\") missing")
	}
	text := string(raw)
	for _, want := range []string{
		"never writes any Git config file",
		"git config --global gpg.format ssh",
		"git config --global user.signingKey gw:gateway",
		"commit.gpgSign true",
		"gw caps",
		"allowedSignersFile",
		"gpg.format=openpgp",
		"gpg.ssh.program",
		"sign:commit",
		"commit_identity",
		"tag signing",
		"signed pushes",
		"./gw:gateway",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("docs topic git missing %q", want)
		}
	}
	if strings.Contains(text, "--gw-signing-key") {
		t.Error("docs topic git still mentions removed --gw-signing-key")
	}
	commitIdx := strings.Index(text, "commit -S")
	if commitIdx < 0 {
		t.Fatal("docs topic git missing commit -S example")
	}
	for _, optIn := range []string{
		"git config --global gpg.format ssh",
		"git config --global user.signingKey gw:gateway",
	} {
		if idx := strings.Index(text, optIn); idx < 0 || idx > commitIdx {
			t.Errorf("docs topic git must show %q before commit -S example (optIn=%d commit=%d)", optIn, idx, commitIdx)
		}
	}
}

// TestSCPDiagnosticQualified checks that the SSH docs and the agent skill
// say plain scp and sftp bypass gw, show gw's diagnostic only for scp
// directed through gw with -S, and point at rsync and tar instead.
func TestSCPDiagnosticQualified(t *testing.T) {
	norm := func(b []byte) string { return strings.Join(strings.Fields(string(b)), " ") }
	topic, ok := docs.Topic("ssh")
	if !ok {
		t.Fatal(`Topic("ssh") missing`)
	}
	skill, err := os.ReadFile(filepath.Join("..", "..", "examples", "skills", "gw", "references", "ssh.md"))
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		text string
		want []string
	}{
		"docs topic ssh": {norm(topic), []string{
			"Plain `scp` and `sftp` run the system `ssh` (`/usr/bin/ssh`), not gw",
			"When directed through gw with `-S` and gw's `ssh` link",
			"use `rsync -e 'gw ssh'` or `tar` over `gw ssh`",
		}},
		"skill reference ssh.md": {norm(skill), []string{
			"Plain scp runs the system ssh, not gw",
			"directed through gw (`-S` with gw's `ssh` link)",
			"Use `rsync -e 'gw ssh'` or tar over `gw ssh` instead",
		}},
	} {
		for _, w := range c.want {
			if !strings.Contains(c.text, w) {
				t.Errorf("%s does not say %q", name, w)
			}
		}
	}
}

// TestGitDroppedConnectionQualified checks what the SSH docs and the agent
// skill say about a git fetch or push whose grant ends: the SSH helper's
// line and exit status, and git's own result only as depending on how far
// it got (exit 128 when dropped early), never as always 128.
func TestGitDroppedConnectionQualified(t *testing.T) {
	norm := func(b []byte) string { return strings.Join(strings.Fields(string(b)), " ") }
	topic, ok := docs.Topic("ssh")
	if !ok {
		t.Fatal(`Topic("ssh") missing`)
	}
	skill, err := os.ReadFile(filepath.Join("..", "..", "examples", "skills", "gw", "references", "github.md"))
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		text      string
		want      []string
		forbidden []string
	}{
		"docs topic ssh": {norm(topic), []string{
			"prints OpenSSH's `Connection to github.com closed by remote host.` and exits 255",
			"What git then reports depends on how far it got",
			"dropped before GitHub answered, git prints `fatal: Could not read from remote repository.` and exits 128",
			"(a push with nothing left to send exits 1)",
		}, []string{"with exit status 128."}},
		"skill reference github.md": {norm(skill), []string{
			"prints `Connection to github.com closed by remote host.`",
			"git's result depends on how far it got",
			"later it may exit 1 or even 0",
		}, []string{"git fails with exit 128"}},
	} {
		for _, w := range c.want {
			if !strings.Contains(c.text, w) {
				t.Errorf("%s does not say %q", name, w)
			}
		}
		for _, f := range c.forbidden {
			if strings.Contains(c.text, f) {
				t.Errorf("%s still says %q", name, f)
			}
		}
	}
}

func TestHetznerAndCloudflareSelectionDocsAccountForStandingAccess(t *testing.T) {
	norm := func(b []byte) string { return strings.Join(strings.Fields(string(b)), " ") }

	hcloudTopic, ok := docs.Topic("hcloud")
	if !ok {
		t.Fatal(`Topic("hcloud") missing`)
	}
	cfTopic, ok := docs.Topic("cloudflare")
	if !ok {
		t.Fatal(`Topic("cloudflare") missing`)
	}
	hetznerSkill, err := os.ReadFile(filepath.Join("..", "..", "examples", "skills", "gw", "references", "hetzner.md"))
	if err != nil {
		t.Fatal(err)
	}
	cfSkill, err := os.ReadFile(filepath.Join("..", "..", "examples", "skills", "gw", "references", "cloudflare.md"))
	if err != nil {
		t.Fatal(err)
	}

	if got := norm(hcloudTopic); !strings.Contains(got, "live grant or standing access") ||
		strings.Contains(got, "When exactly one project has a live grant, `gw hcloud` selects it") {
		t.Errorf("docs topic hcloud omits standing access from automatic selection rule")
	}
	if got := string(hetznerSkill); !strings.Contains(got, "GW_HCLOUD_PROJECT=<project> gw hcloud server list") ||
		!strings.Contains(got, "GW_HCLOUD_PROJECT=<project> gw hcloud server create") {
		t.Errorf("hetzner.md skill examples must set GW_HCLOUD_PROJECT when staging standing access competes with prod")
	}
	if got := norm(cfTopic); !strings.Contains(got, "combines live grants and exact standing rules") ||
		strings.Contains(got, "When exactly one Cloudflare grant is live, or one standing rule names a single scope and target and no grant is live") {
		t.Errorf("docs topic cloudflare still omits competing standing access from single-grant selection rule")
	}
	if got := norm(cfSkill); !strings.Contains(got, "live Cloudflare grants and exact standing rules together name one") {
		t.Errorf("cloudflare.md skill reference omits combined live+standing candidate rule")
	}
}
