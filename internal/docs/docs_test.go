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
