package gwclient

import (
	"context"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/hcloudproxy/hetznerpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
)

// policyHintSession enrolls an agent with the real Baxter, its policy
// changed by configure, and returns the session and its capabilities.
func policyHintSession(t *testing.T, configure func(*config.Config)) (*GatewaySession, CapabilitiesResponse) {
	t.Helper()
	baseNow := time.Date(2026, 7, 1, 10, 0, 0, 0, time.UTC)
	rt := startRealAPITestServerWith(t, baseNow, configure)
	workDir := t.TempDir()
	gwDir := filepath.Join(workDir, ".bx")
	if _, err := Init(context.Background(), InitOptions{Cwd: workDir, Getenv: rt.env(gwDir), Now: rt.Now}); err != nil {
		t.Fatalf("Init: %v", err)
	}
	sess, err := OpenGatewaySession(context.Background(), SessionOptions{Cwd: workDir, Mode: CallModeControl, Getenv: rt.envNoToken(gwDir), Now: rt.Now})
	if err != nil {
		t.Fatalf("OpenGatewaySession: %v", err)
	}
	t.Cleanup(func() { sess.Close() })
	caps, err := sess.GetCapabilities(context.Background())
	if err != nil {
		t.Fatalf("GetCapabilities: %v", err)
	}
	return sess, caps
}

var gwAddCommand = regexp.MustCompile(`bx add '([^']*)'`)

// requireHintAccepted fails unless Baxter accepts every pair msg tells
// the agent to bx add.
func requireHintAccepted(t *testing.T, sess *GatewaySession, msg string) {
	t.Helper()
	for _, m := range gwAddCommand.FindAllStringSubmatch(msg, -1) {
		perm, target, _ := strings.Cut(m[1], "=")
		if _, err := sess.SubmitRequest(context.Background(), RequestSubmissionInput{Pairs: []PairInput{{Permission: perm, Target: target}}}); err != nil {
			t.Errorf("bx add %s from the hint is refused: %s", m[1], FormatClientError(err))
		}
	}
}

// What gw says without a Hetzner grant follows policy per permission: a
// project whose rules allow only DNS on a zone, only write, or only Cloud
// read is not reported as refused, and gw names only grants Baxter
// accepts. Before, one refused bit stood for both read permissions, so the
// DNS-only and write-only projects got "ask the human" and the Cloud-only
// project got a hetzner:storage:read command policy refuses. A label rule
// is named only with a label key in the project's scope-label-keys: before,
// the nolabel and otherkey projects got bx add commands for env=dev that
// Baxter refuses as invalid pairs.
func TestHCloudHintFollowsPolicyPerPermission(t *testing.T) {
	sess, caps := policyHintSession(t, func(cfg *config.Config) {
		cfg.Hetzner.Projects = map[string]hetznerpolicy.HetznerProjectConfig{
			"dnsonly":   {Token: secret.New("dns-tok")},
			"writeonly": {Token: secret.New("write-tok")},
			"cloudonly": {Token: secret.New("cloud-tok")},
			"unruled":   {Token: secret.New("other-tok")},
			"nolabel":   {Token: secret.New("nolabel-tok")},
			"otherkey":  {Token: secret.New("otherkey-tok"), ScopeLabelKeys: []string{"team"}},
			"labelled":  {Token: secret.New("labelled-tok"), ScopeLabelKeys: []string{"env"}},
		}
		delete(cfg.CredentialGroups, "auto-hcloud")
		delete(cfg.Access, "auto-hcloud")
		cfg.CredentialGroups["approved-hetzner"] = []string{"hcloud:dns dnsonly/example.com", "hcloud:write writeonly",
			"hcloud:write nolabel[env=dev]", "hcloud:* otherkey[env=dev]", "hcloud:* labelled[env=dev]"}
		// An approver, not standing access: the projects hold no Hetzner
		// access until a grant.
		cfg.Access["approved-hetzner"] = &config.AccessEntry{Principals: []string{"user:alice"}}
		cfg.CredentialGroups["manual-hetzner"] = []string{"hcloud:read cloudonly"}
		cfg.Access["manual-hetzner"] = &config.AccessEntry{Principals: []string{"user:alice"}}
	})
	for _, tc := range []struct{ project, want string }{
		{"dnsonly", "no matching Hetzner grant; Baxter policy refuses hcloud:read and hetzner:storage:read on dnsonly; " +
			"it allows hcloud:dns=dnsonly/example.com (run: bx add 'hcloud:dns=dnsonly/example.com')"},
		{"writeonly", "no matching Hetzner grant; Baxter policy refuses hcloud:read and hetzner:storage:read on writeonly; " +
			"it allows hcloud:write=writeonly (run: bx add 'hcloud:write=writeonly')"},
		{"cloudonly", "no matching Hetzner grant; run: bx add 'hcloud:read=cloudonly' (Baxter policy refuses hetzner:storage:read on cloudonly)"},
		{"nolabel", "no matching Hetzner grant; Baxter policy does not allow a Hetzner grant on nolabel: ask the human"},
		{"otherkey", "no matching Hetzner grant; Baxter policy does not allow a Hetzner grant on otherkey: ask the human"},
		{"labelled", "no matching Hetzner grant; Baxter policy refuses hcloud:read and hetzner:storage:read on labelled; " +
			"it allows hcloud:dangerous=labelled[env=dev] (run: bx add 'hcloud:dangerous=labelled[env=dev]'), " +
			"hcloud:write=labelled[env=dev] (run: bx add 'hcloud:write=labelled[env=dev]')"},
		{"unruled", "no matching Hetzner grant; Baxter policy does not allow a Hetzner grant on unruled: ask the human"},
	} {
		t.Run(tc.project, func(t *testing.T) {
			_, err := matchHCloudProject(tc.project, caps.LiveGrants, caps.HetznerProjects, time.Now())
			got := FormatClientError(err)
			if got != tc.want {
				t.Fatalf("hint = %q\nwant   %q", got, tc.want)
			}
			requireHintAccepted(t, sess, got)
		})
	}
}
