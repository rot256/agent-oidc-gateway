package docs_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestDeployVerifiesGatewayBeforeInstalling(t *testing.T) {
	raw, err := os.ReadFile("../../docs/deploy.md")
	if err != nil {
		t.Fatal(err)
	}
	var script string
	for _, block := range strings.Split(string(raw), "\x60\x60\x60sh\n")[1:] {
		script, _, _ = strings.Cut(block, "\x60\x60\x60")
		if strings.Contains(script, "gh release download") {
			break
		}
	}
	bin := t.TempDir()
	for name, stub := range map[string]string{
		"gh":        "#!/bin/sh\necho gh \"$1\"\nif [ \"$1\" = release ]; then : >SHA256SUMS; fi\n[ \"$1\" != attestation ] || [ \"$FAIL_ATTESTATION\" != yes ]\n",
		"sha256sum": "#!/bin/sh\necho sha256sum\n",
		"cosign":    "#!/bin/sh\necho cosign\n",
		"install":   "#!/bin/sh\necho install\n",
	} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(stub), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	for _, fail := range []string{"no", "yes"} {
		t.Run("fail attestation "+fail, func(t *testing.T) {
			t.Setenv("FAIL_ATTESTATION", fail)
			cmd := exec.CommandContext(t.Context(), "sh", "-c", script)
			cmd.Dir = t.TempDir()
			out, err := cmd.CombinedOutput()
			if fail == "yes" {
				if err == nil || strings.Contains(string(out), "install") {
					t.Fatalf("failed attestation must stop installation: %v\n%s", err, out)
				}
			} else if err != nil || string(out) != "gh release\ngh attestation\ncosign\nsha256sum\ninstall\n" {
				t.Fatalf("expected download, verification, then installation: %v\n%s", err, out)
			}
		})
	}
}
