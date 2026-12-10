package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/cloudflare"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	cffake "github.com/rot256/agent-oidc-gateway/internal/testfixture/cloudflare"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/examplegateway"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/githubrepo"
)

// The agent skill says, for every `gw add` it shows, what the usual policy
// (examples/gateway.yaml) does with it. Each `gw add` line in a code block
// ends with a claim comment, read by TestSkillAddClaims:
//
//	gw add sign:commit                  # needs approval
//	gw add hcloud:read=<project>        # staging: no approval; prod: needs approval
//
// A parenthesized note may follow, as in "# needs approval (exit 10)".
// The claims are "no approval" (every pair is granted at once), "needs
// approval" (the request waits for a human) and "refused" (the gateway
// rejects the request). A line naming <project> has one claim for every
// configured Hetzner project, or a single claim that holds for all of them.
//
// The test runs each line as gw does: gw add's own argument parser, then the
// request it sends, answered by a gateway running examples/gateway.yaml.

type skillClaim string

const (
	claimNoApproval    skillClaim = "no approval"
	claimNeedsApproval skillClaim = "needs approval"
	claimRefused       skillClaim = "refused"
)

const (
	skillAgentName     = "worker"
	skillProjectHolder = "<project>"
	// skillAgentPublicIP stands for the agent's public address: what an
	// explicit --source-ip <ip> gives and what gw add looks up by default.
	skillAgentPublicIP = "1.2.3.4"
)

// skillPlaceholders are replaced by names from examples/gateway.yaml.
var skillPlaceholders = strings.NewReplacer(
	"OWNER/REPO", "acme/widgets",
	"<name>", skillAgentName,
	"<template>", "example-role",
	"<box>", "box1",
	"<account>", "agent",
	"<secret>", "example-api",
	"<ip>", skillAgentPublicIP,
)

// gwAddMention finds `gw add` anywhere in the command part of a code line.
var gwAddMention = regexp.MustCompile(`(^|[^A-Za-z0-9_./-])gw\s+add($|[^A-Za-z0-9_-])`)

// skillAdd is one line of a code block that mentions `gw add`.
type skillAdd struct {
	where   string // page:line
	command string
	comment string
	// plain is false when the line does more than run gw add (a prefix, a
	// chain, output that quotes the command): its claim cannot be checked.
	plain bool
	// after lists the commands that follow in the same code block, other
	// than gw add and gw caps.
	after []string
}

func loadSkillAdds(t *testing.T, dir string) []skillAdd {
	t.Helper()
	paths := []string{filepath.Join(dir, "SKILL.md")}
	refs, err := filepath.Glob(filepath.Join(dir, "references", "*.md"))
	if err != nil {
		t.Fatal(err)
	}
	if len(refs) == 0 {
		t.Fatalf("skill has no reference pages under %s", dir)
	}
	paths = append(paths, refs...)
	var adds []skillAdd
	for _, p := range paths {
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		rel, _ := filepath.Rel(dir, p)
		var logical string
		start, block, blockStart := 0, 0, len(adds)
		for _, ml := range markdownLines(string(raw)) {
			if !ml.fenced {
				logical = ""
				continue
			}
			if ml.block != block {
				block, blockStart, logical = ml.block, len(adds), ""
			}
			if logical == "" {
				start = ml.no
			}
			if cont, ok := strings.CutSuffix(ml.text, "\\"); ok {
				logical += cont
				continue
			}
			logical += ml.text
			cmd := strings.TrimSpace(logical)
			logical = ""
			command, comment := splitShellComment(cmd)
			if !gwAddMention.MatchString(command) {
				if command != "" && command != "gw caps" && !strings.HasPrefix(command, "gw caps ") {
					for i := blockStart; i < len(adds); i++ {
						adds[i].after = append(adds[i].after, command)
					}
				}
				continue
			}
			adds = append(adds, skillAdd{
				where:   filepath.ToSlash(rel) + ":" + fmt.Sprint(start),
				command: command,
				comment: comment,
				plain:   command == "gw add" || strings.HasPrefix(command, "gw add "),
			})
		}
	}
	return adds
}

// splitShellComment splits a shell line at the first unquoted " #".
func splitShellComment(line string) (command, comment string) {
	var quote rune
	for i, r := range line {
		switch {
		case quote != 0:
			if r == quote {
				quote = 0
			}
		case r == '\'' || r == '"':
			quote = r
		case r == '#' && i > 0 && (line[i-1] == ' ' || line[i-1] == '\t'):
			return strings.TrimSpace(line[:i]), strings.TrimSpace(line[i+1:])
		}
	}
	return strings.TrimSpace(line), ""
}

// shellWords splits a command into words, honouring single and double quotes.
// ok is false for an unterminated quote or an unquoted shell operator, which
// includes the < of an unfilled placeholder.
func shellWords(command string) (words []string, ok bool) {
	var cur strings.Builder
	in, quote := false, rune(0)
	for _, r := range command {
		switch {
		case quote != 0:
			if r == quote {
				quote = 0
			} else {
				cur.WriteRune(r)
			}
		case r == '\'' || r == '"':
			quote, in = r, true
		case r == ' ' || r == '\t':
			if in {
				words = append(words, cur.String())
				cur.Reset()
				in = false
			}
		case strings.ContainsRune("|&;<>()$`", r):
			return nil, false
		default:
			cur.WriteRune(r)
			in = true
		}
	}
	if quote != 0 {
		return nil, false
	}
	if in {
		words = append(words, cur.String())
	}
	return words, true
}

// claimNote is an optional note after the claims, such as "(exit 10)".
var claimNote = regexp.MustCompile(`\s*\([^()]*\)$`)

// parseSkillClaims reads a claim comment into one claim per Hetzner project
// ("" when the claim holds for every project).
func parseSkillClaims(comment string) (map[string]skillClaim, bool) {
	out := map[string]skillClaim{}
	comment = claimNote.ReplaceAllString(comment, "")
	for part := range strings.SplitSeq(comment, ";") {
		part = strings.TrimSpace(part)
		key, claim, keyed := strings.Cut(part, ": ")
		if !keyed {
			key, claim = "", part
		}
		switch c := skillClaim(claim); c {
		case claimNoApproval, claimNeedsApproval, claimRefused:
			if _, dup := out[key]; dup {
				return nil, false
			}
			out[key] = c
		default:
			return nil, false
		}
	}
	if _, all := out[""]; all && len(out) > 1 {
		return nil, false
	}
	return out, true
}

// skillGateway is a gateway running examples/gateway.yaml with one enrolled
// agent named skillAgentName and nothing granted or pending.
type skillGateway struct {
	mgr  *credservice.Manager
	peer *http.Request
}

func newSkillGateway(t *testing.T, exampleYAML []byte, cf *cffake.Fake) *skillGateway {
	t.Helper()
	cfg, err := config.ParseStrict(exampleYAML)
	if err != nil {
		t.Fatalf("examples/gateway.yaml: %v", err)
	}
	enrolled.Config(t, cfg, time.Now())
	cfg.Agent.HTTPSOrigin = enrolled.Origin
	cfg.Cloudflare.APIToken = secret.New(cffake.AdminToken)
	mgr, err := credservice.NewUnlocked(cfg, auditlog.New(io.Discard, 50),
		credservice.WithGitHubRepoResolver(githubrepo.Resolve),
		credservice.WithCloudflareOptions(cloudflare.WithBaseURL(cf.BaseURL()), cloudflare.WithUpstreamCA(cf.CAPEM)),
	)
	if err != nil {
		t.Fatalf("NewUnlocked(examples/gateway.yaml): %v", err)
	}
	t.Cleanup(func() { _ = mgr.Close() })
	peer, _ := enrolled.Request(t, mgr.AgentHandler(), enrolled.Origin, enrolled.Token, skillAgentName)
	return &skillGateway{mgr: mgr, peer: peer}
}

func (g *skillGateway) call(t *testing.T, method, route string, body []byte) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequestWithContext(t.Context(), method, enrolled.Origin+route, bytes.NewReader(body))
	r.TLS = g.peer.TLS
	out := httptest.NewRecorder()
	g.mgr.AgentHandler().ServeHTTP(out, r)
	return out
}

// add sends what gw add sends for cmd and says what the gateway did with
// it. why explains a refusal.
func (g *skillGateway) add(t *testing.T, cmd addCommand) (claim skillClaim, why string) {
	t.Helper()
	in := cmd.input
	if cmd.lookupSourceIP {
		res := g.call(t, http.MethodGet, gwclient.RouteCapabilities, nil)
		if res.Code != http.StatusOK {
			t.Fatalf("capabilities: HTTP %d: %s", res.Code, res.Body)
		}
		var caps gwclient.CapabilitiesResponse
		if err := json.Unmarshal(res.Body.Bytes(), &caps); err != nil {
			t.Fatalf("capabilities: %v", err)
		}
		for _, i := range awsAutoSourceIPIndices(in.Pairs, caps.AWSTemplates) {
			in.Pairs[i].SourceIP = skillAgentPublicIP
		}
	}
	body, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	res := g.call(t, http.MethodPost, gwclient.RouteRequests, body)
	if res.Code == http.StatusOK {
		var sub gwclient.RequestSubmission
		if err := json.Unmarshal(res.Body.Bytes(), &sub); err != nil {
			t.Fatalf("request: %v: %s", err, res.Body)
		}
		switch sub.Status {
		case gwclient.RequestStateApproved:
			return claimNoApproval, ""
		case gwclient.RequestStatePending:
			return claimNeedsApproval, ""
		}
		t.Fatalf("request: unexpected status %q: %s", sub.Status, res.Body)
	}
	if res.Code >= 500 {
		t.Fatalf("request: HTTP %d: %s", res.Code, res.Body)
	}
	return claimRefused, strings.TrimSpace(res.Body.String())
}

// checkSkillAddClaims checks every `gw add` in the code blocks of the skill
// at dir against the example config and reports each mismatch through errorf.
func checkSkillAddClaims(t *testing.T, dir string, errorf func(format string, args ...any)) {
	t.Helper()
	exampleYAML := examplegateway.Filled(t, filepath.Join("..", ".."))
	cfg, err := config.ParseStrict(exampleYAML)
	if err != nil {
		t.Fatal(err)
	}
	projects := slices.Sorted(func(yield func(string) bool) {
		for name := range cfg.Hetzner.Projects {
			if !yield(name) {
				return
			}
		}
	})
	if len(projects) == 0 {
		t.Fatal("examples/gateway.yaml configures no Hetzner project")
	}
	cf := cffake.New(t, false)

	adds := loadSkillAdds(t, dir)
	if len(adds) == 0 {
		t.Fatal("found no gw add in the skill's code blocks")
	}
	for _, add := range adds {
		if !add.plain {
			errorf("%s: %q runs gw add as part of something else; show each gw add on its own line with a claim comment", add.where, add.command)
			continue
		}
		claims, ok := parseSkillClaims(add.comment)
		if !ok {
			errorf("%s: %q has no claim comment (# no approval, # needs approval, # refused, or <project>: <claim>; ...)", add.where, add.command)
			continue
		}
		values := []string{""}
		if strings.Contains(add.command, skillProjectHolder) {
			if _, all := claims[""]; !all {
				keys := slices.Sorted(func(yield func(string) bool) {
					for k := range claims {
						if !yield(k) {
							return
						}
					}
				})
				if !slices.Equal(keys, projects) {
					errorf("%s: claims name projects %v, want one claim or one per project %v", add.where, keys, projects)
					continue
				}
			}
			values = projects
		} else if _, all := claims[""]; !all {
			errorf("%s: per-project claims on a gw add without %s", add.where, skillProjectHolder)
			continue
		}
		refusedEverywhere := true
		for _, project := range values {
			want, ok := claims[project]
			if !ok {
				want = claims[""]
			}
			if want != claimRefused {
				refusedEverywhere = false
			}
			command := skillPlaceholders.Replace(add.command)
			if project != "" {
				command = strings.ReplaceAll(command, skillProjectHolder, project)
			}
			words, ok := shellWords(command)
			if !ok {
				errorf("%s: %q is not one plain gw add, or has a placeholder the test does not fill", add.where, add.command)
				break
			}
			cmd, msg, ok := parseAddArgs(words[2:])
			if !ok {
				errorf("%s: %q: gw add refuses its arguments: %s", add.where, add.command, msg)
				break
			}
			if cmd.help || cmd.jsonSource != "" {
				errorf("%s: %q sends no request built from its arguments", add.where, add.command)
				break
			}
			got, why := newSkillGateway(t, exampleYAML, cf).add(t, cmd)
			if got != want {
				label := ""
				if project != "" {
					label = " (" + project + ")"
				}
				errorf("%s: %q%s claims %q, but the usual policy gives %q %s", add.where, add.command, label, want, got, why)
			}
		}
		// A pasted block stops working at a refused gw add; show the refusal
		// in a block of its own.
		if refusedEverywhere && len(add.after) > 0 {
			errorf("%s: %q is refused, but its code block goes on to run %q", add.where, add.command, add.after)
		}
	}
}

// TestSkillAddClaims checks the approval claim on every `gw add` the skill
// shows against examples/gateway.yaml.
func TestSkillAddClaims(t *testing.T) {
	checkSkillAddClaims(t, skillDir, t.Errorf)
}

// A claim that the policy contradicts, a gw add without a claim, and a gw
// add the claim check cannot run, fail with the matching complaint.
func TestSkillAddClaimsCatchesWrongClaims(t *testing.T) {
	const (
		mismatch       = "claims %q, but"
		noClaim        = "has no claim comment"
		noProject      = "want one claim or one per project"
		notPlain       = "runs gw add as part of something else"
		badArgs        = "gw add refuses its arguments"
		refusedThenRun = "is refused, but its code block goes on"
	)
	for _, tc := range []struct {
		name, page, want string
	}{
		// The first github.md example at 8d21e98: PR write needs a human.
		{"pr write claimed free", "```sh\ngw add github:read=OWNER/REPO 'github:contents:write=OWNER/REPO@agent/<name>/*' \\\n  github:pull-requests:write=OWNER/REPO   # no approval\n```\n", mismatch},
		{"no claim", "```sh\ngw add github:read=OWNER/REPO\n```\n", noClaim},
		{"unknown claim", "```sh\ngw add github:read=OWNER/REPO # approval-free\n```\n", noClaim},
		{"missing project", "```sh\ngw add hcloud:read=<project> # staging: no approval\n```\n", noProject},
		{"refused pair", "```sh\ngw add 'github:contents:write=OWNER/REPO@tag:v*' # needs approval\n```\n", mismatch},
		{"approval-free claimed pending", "```sh\ngw add github:read=OWNER/REPO # needs approval\n```\n", mismatch},
		{"staging write claimed", "```sh\ngw add hcloud:write=<project> # needs approval\n```\n", mismatch},
		// Review of 8d78ec8: lines that do more than run gw add went unchecked.
		{"chained", "```sh\ncd REPO && gw add github:pull-requests:write=OWNER/REPO   # no approval\n```\n", notPlain},
		{"env prefix", "```sh\nFOO=1 gw add github:pull-requests:write=OWNER/REPO   # no approval\n```\n", notPlain},
		{"quoted in output", "```\nrejected (run: gw add 'github:contents:write=OWNER/REPO@feat/x')\n```\n", notPlain},
		// Review of 8d78ec8: flag values were not checked.
		{"lifetime over a year", "```sh\ngw add github:read=OWNER/REPO --lifetime 400d   # no approval\n```\n", mismatch},
		{"zero redemptions", "```sh\ngw add github:read=OWNER/REPO --max-redemptions 0   # no approval\n```\n", badArgs},
		// Review of 8d78ec8: an indented fence hid its block.
		{"fence in a list item", "1. Ask for PR write:\n\n   ```sh\n   gw add github:pull-requests:write=OWNER/REPO   # no approval\n   ```\n", mismatch},
		{"tilde fence", "~~~sh\ngw add github:pull-requests:write=OWNER/REPO   # no approval\n~~~\n", mismatch},
		// Review of 8d78ec8: pasted blocks went on after a refused gw add.
		{"refused then used", "```sh\ngw add 'github:contents:write=OWNER/REPO@tag:v*'   # refused\ngw wait\ngw git push origin v1\n```\n", refusedThenRun},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.MkdirAll(filepath.Join(dir, "references"), 0o755); err != nil {
				t.Fatal(err)
			}
			page := "# Page\n\n" + tc.page
			for _, name := range []string{"SKILL.md", filepath.Join("references", "page.md")} {
				if err := os.WriteFile(filepath.Join(dir, name), []byte(page), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			var errs []string
			checkSkillAddClaims(t, dir, func(format string, args ...any) {
				errs = append(errs, format)
			})
			if !slices.ContainsFunc(errs, func(f string) bool { return strings.Contains(f, tc.want) }) {
				t.Errorf("%q: got complaints %q, want one containing %q", tc.page, errs, tc.want)
			}
		})
	}
}
