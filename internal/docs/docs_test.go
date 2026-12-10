package docs_test

import (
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
