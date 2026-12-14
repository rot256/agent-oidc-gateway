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
		"bx env",
		"bx aws-ip",
		"bx ci-log",
		"bx use",
		"bx clone",
		"bx wire",
		"bx sign",
		"bx whoami",
		"bx request",
		"bx release",
		"mcp",
		"```yaml",
		"credential-groups:",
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
		bxIdx := strings.Index(text, "bx ")
		if bxIdx < 0 {
			t.Fatalf("Topic(%q) does not demonstrate bx CLI usage", name)
		}
		if httpIdx := strings.Index(text, "\n## HTTP"); httpIdx >= 0 && bxIdx > httpIdx {
			t.Fatalf("Topic(%q) mentions bx CLI after HTTP section (bx=%d http=%d)", name, bxIdx, httpIdx)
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
		"git config --global user.signingKey bx:bastion",
		"commit.gpgSign true",
		"bx caps",
		"allowedSignersFile",
		"gpg.format=openpgp",
		"gpg.ssh.program",
		"sign:commit",
		"commit_identity",
		"tag signing",
		"signed pushes",
		"./bx:bastion",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("docs topic git missing %q", want)
		}
	}
	if strings.Contains(text, "--gw-signing-key") || strings.Contains(text, "--bx-signing-key") {
		t.Error("docs topic git still mentions removed signing-key flag")
	}
	commitIdx := strings.Index(text, "commit -S")
	if commitIdx < 0 {
		t.Fatal("docs topic git missing commit -S example")
	}
	for _, optIn := range []string{
		"git config --global gpg.format ssh",
		"git config --global user.signingKey bx:bastion",
	} {
		if idx := strings.Index(text, optIn); idx < 0 || idx > commitIdx {
			t.Errorf("docs topic git must show %q before commit -S example (optIn=%d commit=%d)", optIn, idx, commitIdx)
		}
	}
}

// TestSCPDiagnosticQualified checks that the SSH docs and the agent skill
// say plain scp and sftp bypass bx, show bx's diagnostic only for scp
// directed through bx with -S, and point at rsync and tar instead.
func TestSCPDiagnosticQualified(t *testing.T) {
	norm := func(b []byte) string { return strings.Join(strings.Fields(string(b)), " ") }
	topic, ok := docs.Topic("ssh")
	if !ok {
		t.Fatal(`Topic("ssh") missing`)
	}
	skill, err := os.ReadFile(filepath.Join("..", "..", "skill", "references", "ssh.md"))
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		text string
		want []string
	}{
		"docs topic ssh": {norm(topic), []string{
			"Plain `scp` and `sftp` run the system `ssh` (`/usr/bin/ssh`), not bx",
			"When directed through bx with `-S` and bx's `ssh` link",
			"use `rsync -e 'bx ssh'` or `tar` over `bx ssh`",
		}},
		"skill reference ssh.md": {norm(skill), []string{
			"Plain scp runs the system ssh, not bx",
			"directed through bx (`-S` with bx's `ssh` link)",
			"Use `rsync -e 'bx ssh'` or tar over `bx ssh` instead",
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
	skill, err := os.ReadFile(filepath.Join("..", "..", "skill", "references", "github.md"))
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
	hetznerSkill, err := os.ReadFile(filepath.Join("..", "..", "skill", "references", "hetzner.md"))
	if err != nil {
		t.Fatal(err)
	}
	cfSkill, err := os.ReadFile(filepath.Join("..", "..", "skill", "references", "cloudflare.md"))
	if err != nil {
		t.Fatal(err)
	}

	if got := norm(hcloudTopic); !strings.Contains(got, "live grant or standing access") ||
		strings.Contains(got, "When exactly one project has a live grant, `bx hcloud` selects it") {
		t.Errorf("docs topic hcloud omits standing access from automatic selection rule")
	}
	if got := string(hetznerSkill); !strings.Contains(got, "BX_HCLOUD_PROJECT=<project> bx hcloud server list") ||
		!strings.Contains(got, "BX_HCLOUD_PROJECT=<project> bx hcloud server create") {
		t.Errorf("hetzner.md skill examples must set BX_HCLOUD_PROJECT when staging standing access competes with prod")
	}
	if got := norm(cfTopic); !strings.Contains(got, "combines live grants and exact standing rules") ||
		strings.Contains(got, "When exactly one Cloudflare grant is live, or one standing rule names a single scope and target and no grant is live") {
		t.Errorf("docs topic cloudflare still omits competing standing access from single-grant selection rule")
	}
	if got := norm(cfSkill); !strings.Contains(got, "live Cloudflare grants and exact standing rules together name one") {
		t.Errorf("cloudflare.md skill reference omits combined live+standing candidate rule")
	}
}
