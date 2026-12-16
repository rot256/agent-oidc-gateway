package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
)

// Every `gw ssh` example in the skill runs on the box as written. ssh (and
// gw ssh, like it) joins the remote words with spaces and the box's shell
// parses the result again, so `sh -c 'df -h && free -m'` reaches the box
// as `sh -c df -h && free -m`: df runs without -h. Each example's remote
// words are run here both ways, with recording stand-ins for the commands:
// as the agent meant them (one word: a shell command; several: the argv
// itself) and as gw ssh sends them. The commands must see the same
// arguments.
func TestSkillSSHExamplesRunAsWritten(t *testing.T) {
	page := skillPageNamed(t, loadSkill(t), "references/ssh.md")
	cmds, err := codeCommands(page.lines)
	if err != nil {
		t.Fatal(err)
	}
	const sshHost = "gw.example"
	getenv := func(k string) string {
		if k == gwclient.EnvSSHHost {
			return sshHost
		}
		return ""
	}
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	seen := 0
	for _, c := range cmds {
		line, ok := strings.CutPrefix(strings.TrimSpace(c.text), "bx ssh ")
		if !ok {
			continue
		}
		seen++
		line = strings.NewReplacer("<box>", "web", "<account>", "deploy", "<ssh_host>", sshHost).Replace(line)
		args := splitLikeShell(t, sh, line)
		inv := gwclient.ClassifySSHArgs(args, getenv, func() ([]gwclient.BoxCapability, error) {
			return []gwclient.BoxCapability{{Name: "web", Host: "web.example:22", Accounts: []string{"deploy"}}}, nil
		})
		if inv.Action != gwclient.SSHActionGateway || inv.Box != "web" || inv.User != "deploy" {
			t.Errorf("ssh.md:%d: gw ssh %s is not a Baxter invocation (%v)", c.no, line, inv.Err)
			continue
		}
		// The remote words are what follows the destination.
		dest := slices.Index(args, "deploy@web")
		remote := args[dest+1:]
		if len(remote) == 0 {
			if inv.Command != "" {
				t.Errorf("ssh.md:%d: shell example ran %q", c.no, inv.Command)
			}
			continue
		}
		meant := remote
		if len(remote) == 1 {
			meant = []string{"sh", "-c", remote[0]}
		}
		want := recordRemote(t, sh, meant)
		got := recordRemote(t, sh, []string{"sh", "-c", inv.Command})
		if want != got {
			t.Errorf("ssh.md:%d: gw ssh %s\nruns on the box as:\n%s\nnot as written:\n%s", c.no, line, got, want)
		}
	}
	if seen == 0 {
		t.Fatal("ssh.md has no bx ssh examples; the probe is broken")
	}
}

// splitLikeShell splits line into words as the agent's shell does.
func splitLikeShell(t *testing.T, sh, line string) []string {
	t.Helper()
	cmd := exec.Command(sh, "-c", `eval "set -- $1"; for a; do printf '%s\0' "$a"; done`, "sh", line)
	cmd.Dir = t.TempDir() // an example may redirect output to a file
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("split %q: %v", line, err)
	}
	return strings.Split(strings.TrimSuffix(string(out), "\x00"), "\x00")
}

// recordRemote runs argv with every command but sh replaced by a stand-in
// that records its name and arguments, and returns the record.
func recordRemote(t *testing.T, sh string, argv []string) string {
	t.Helper()
	dir := t.TempDir()
	bin := filepath.Join(dir, "bin")
	log := filepath.Join(dir, "log")
	if err := os.Mkdir(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	script := "#!" + sh + "\n{ printf '%s' \"${0##*/}\"; for a; do printf ' [%s]' \"$a\"; done; echo; } >>" + log + "\n"
	for _, name := range []string{"uptime", "top", "df", "free", "journalctl", "cat", "tar", "ls", "systemctl"} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Env = []string{"PATH=" + bin + ":" + filepath.Dir(sh)}
	cmd.Dir = dir
	cmd.Stdin = bytes.NewReader(nil)
	if argv[0] == "sh" {
		cmd.Path = sh
	} else {
		cmd.Path = filepath.Join(bin, argv[0])
	}
	_ = cmd.Run()
	out, _ := os.ReadFile(log)
	return string(out)
}
