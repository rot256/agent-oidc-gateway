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
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/cloudflare"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/errcode"
	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	cffake "github.com/rot256/agent-oidc-gateway/internal/testfixture/cloudflare"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/examplegateway"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/githubrepo"
)

// The agent skill says, for every `gw add` it shows, what the usual policy
// (examples/baxter.yaml) does with it. Each `gw add` line in a code block
// ends with a claim comment, read by TestSkillAddClaims:
//
//	gw add sign:commit                  # needs approval
//	gw add hcloud:read=<project>        # staging: standing; prod: needs approval
//
// A note may follow: "(exit N)", the status gw add exits with, as in
// "# needs approval (exit 10)", or after "refused" Baxter's error code,
// as in "# refused (invalid_pairs)"; a refusal without one is
// permission_denied.
// The claims are "standing" (every pair is standing access, so the gw add is
// not needed at all), "no approval" (nothing waits and at least one pair is
// granted at once), "needs approval" (the request waits for a human) and
// "refused" (Baxter rejects the request). A line naming <project> has
// one claim for every configured Hetzner project, or a single claim that
// holds for all of them.
//
// The test runs each line as gw does: gw add's own argument parser, then the
// request it sends, answered by a Baxter instance running examples/baxter.yaml.

type skillClaim string

const (
	claimStanding      skillClaim = "standing"
	claimNoApproval    skillClaim = "no approval"
	claimNeedsApproval skillClaim = "needs approval"
	claimRefused       skillClaim = "refused"
)

const (
	skillProjectHolder = "<project>"
	// skillStoredHolder stands for the reference of a secret another agent
	// stored.
	skillStoredHolder = "bxref:stored/<id>"
	// skillAgentPublicIP stands for the agent's public address: what an
	// explicit --source-ip <ip> gives and what gw add looks up by default.
	skillAgentPublicIP = "1.2.3.4"
)

// skillPlaceholders are replaced by names from examples/baxter.yaml.
var skillPlaceholders = strings.NewReplacer(
	"OWNER/REPO", "acme/widgets",
	"OWNER/NUMBER", "acme/7",
	"<template>", "example-role",
	"<box>", "box1",
	"<account>", "agent",
	"<raw-secret>", "deploy-key",
	"<secret>", "example-api",
	"<ip>", skillAgentPublicIP,
)

// gwAddMention finds `gw add` anywhere in the command part of a code line,
// including a path to gw (./gw add, ~/bin/gw add).
var gwAddMention = regexp.MustCompile(`(^|[^A-Za-z0-9_.-])bx\s+add($|[^A-Za-z0-9_-])`)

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

func loadSkillAdds(pages []skillPage) []skillAdd {
	var adds []skillAdd
	for _, page := range pages {
		cmds, err := codeCommands(page.lines)
		if err != nil {
			panic(err) // readSkill has read the same lines
		}
		block, blockStart := 0, len(adds)
		for _, c := range cmds {
			if c.block != block {
				block, blockStart = c.block, len(adds)
			}
			command, comment := splitShellComment(strings.TrimSpace(c.text))
			if !gwAddMention.MatchString(command) {
				if command != "" && command != "bx caps" && !strings.HasPrefix(command, "bx caps ") {
					for i := blockStart; i < len(adds); i++ {
						adds[i].after = append(adds[i].after, command)
					}
				}
				continue
			}
			adds = append(adds, skillAdd{
				where:   page.name + ":" + fmt.Sprint(c.no),
				command: command,
				comment: comment,
				plain:   command == "bx add" || strings.HasPrefix(command, "bx add "),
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

// claimNote is the optional note after the claims: "(exit N)", the status gw
// add exits with, or, after "refused", Baxter's error code, as in
// "# refused (invalid_pairs)". A refusal without a code note is a policy
// refusal, permission_denied.
var claimNote = regexp.MustCompile(`\s*\((?:exit ([0-9]+)|([a-z_]+))\)$`)

// skillClaimNote is a parsed claim note: exit is -1 without an exit note.
type skillClaimNote struct {
	exit int
	code string
}

// parseSkillClaims reads a claim comment into one claim per Hetzner project
// ("" when the claim holds for every project) and its note.
func parseSkillClaims(comment string) (map[string]skillClaim, skillClaimNote, bool) {
	out := map[string]skillClaim{}
	note := skillClaimNote{exit: -1, code: errcode.PermissionDenied.String()}
	codeNote := false
	if m := claimNote.FindStringSubmatch(comment); m != nil {
		if m[1] != "" {
			n, err := strconv.Atoi(m[1])
			if err != nil {
				return nil, skillClaimNote{}, false
			}
			note.exit = n
		} else {
			if !slices.Contains(errcode.All(), m[2]) {
				return nil, skillClaimNote{}, false
			}
			note.code, codeNote = m[2], true
		}
		comment = strings.TrimSuffix(comment, m[0])
	}
	for part := range strings.SplitSeq(comment, ";") {
		part = strings.TrimSpace(part)
		key, claim, keyed := strings.Cut(part, ": ")
		if !keyed {
			key, claim = "", part
		}
		switch c := skillClaim(claim); c {
		case claimStanding, claimNoApproval, claimNeedsApproval, claimRefused:
			if _, dup := out[key]; dup {
				return nil, skillClaimNote{}, false
			}
			if codeNote && c != claimRefused {
				return nil, skillClaimNote{}, false
			}
			out[key] = c
		default:
			return nil, skillClaimNote{}, false
		}
	}
	if _, all := out[""]; all && len(out) > 1 {
		return nil, skillClaimNote{}, false
	}
	return out, note, true
}

// skillGateway is a Baxter instance running examples/baxter.yaml with one enrolled
// agent with nothing granted or pending.
type skillGateway struct {
	mgr       *credservice.Manager
	peer      *http.Request
	storedRef string
	agentName string
}

func newSkillGateway(t *testing.T, exampleYAML []byte, cf *cffake.Fake) *skillGateway {
	t.Helper()
	cfg, err := config.ParseStrict(exampleYAML)
	if err != nil {
		t.Fatalf("examples/baxter.yaml: %v", err)
	}
	enrolled.Config(t, cfg, time.Now())
	cfg.Tokenize.EncryptionKey = enrolled.TokenizeKey
	cfg.Agent.HTTPSOrigin = enrolled.Origin
	cfg.Cloudflare.APIToken = secret.New(cffake.AdminToken)
	mgr, err := credservice.NewUnlocked(cfg, auditlog.New(io.Discard, 50),
		credservice.WithGitHubRepoResolver(githubrepo.Resolve),
		credservice.WithCloudflareOptions(cloudflare.WithBaseURL(cf.BaseURL()), cloudflare.WithUpstreamCA(cf.CAPEM)),
	)
	if err != nil {
		t.Fatalf("NewUnlocked(examples/baxter.yaml): %v", err)
	}
	t.Cleanup(func() { _ = mgr.Close() })
	// Another agent stores a secret, whose reference stands for
	// bxref:stored/<id>.
	other, _ := enrolled.Request(t, mgr.AgentHandler(), enrolled.Origin, enrolled.Token)
	g := &skillGateway{mgr: mgr, peer: other}
	res := g.call(t, http.MethodPost, gwclient.RouteTokenize, []byte(`{"value":"skill-stored-secret"}`))
	var stored gwclient.TokenizeResult
	if res.Code != http.StatusOK || json.Unmarshal(res.Body.Bytes(), &stored) != nil {
		t.Fatalf("tokenize: HTTP %d: %s", res.Code, res.Body)
	}
	peer, enrollment := enrolled.Request(t, mgr.AgentHandler(), enrolled.Origin, enrolled.Token)
	g.peer, g.agentName = peer, enrollment.Name
	g.storedRef = stored.Ref
	return g
}

func (g *skillGateway) call(t *testing.T, method, route string, body []byte) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequestWithContext(t.Context(), method, enrolled.Origin+route, bytes.NewReader(body))
	r.TLS = g.peer.TLS
	out := httptest.NewRecorder()
	g.mgr.AgentHandler().ServeHTTP(out, r)
	return out
}

// skillOutcome is what Baxter did with a gw add: the claim it bears
// out, the status gw add exits with, and for a refusal Baxter's error
// code and response.
type skillOutcome struct {
	claim skillClaim
	exit  int
	code  string
	why   string
}

// add sends what gw add sends for cmd and says what Baxter did with it.
func (g *skillGateway) add(t *testing.T, cmd addCommand) skillOutcome {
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
		for _, i := range awsAutoSourceIPIndicesForAgent(in.Pairs, caps.AWSTemplates, caps.Capabilities, caps.Name) {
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
		exit := exitCodeForRequestState(sub.Status)
		switch sub.Status {
		case gwclient.RequestStateApproved:
			if !slices.ContainsFunc(sub.Pairs, func(p gwclient.RequestPairResult) bool {
				return p.Disposition != gwclient.DispositionStanding
			}) {
				return skillOutcome{claim: claimStanding, exit: int(exit)}
			}
			return skillOutcome{claim: claimNoApproval, exit: int(exit)}
		case gwclient.RequestStatePending:
			return skillOutcome{claim: claimNeedsApproval, exit: int(exit)}
		}
		t.Fatalf("request: unexpected status %q: %s", sub.Status, res.Body)
	}
	if res.Code >= 500 {
		t.Fatalf("request: HTTP %d: %s", res.Code, res.Body)
	}
	var refusal struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if err := json.Unmarshal(res.Body.Bytes(), &refusal); err != nil || refusal.Error.Code == "" {
		t.Fatalf("request: HTTP %d without an error code: %s", res.Code, res.Body)
	}
	// gw add prints the refusal and exits like any other failed request.
	return skillOutcome{claim: claimRefused, exit: int(exitError), code: refusal.Error.Code, why: strings.TrimSpace(res.Body.String())}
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
		t.Fatal("examples/baxter.yaml configures no Hetzner project")
	}
	cf := cffake.New(t, false)

	pages, err := readSkill(dir)
	if err != nil {
		errorf("%v", err)
		return
	}
	adds := loadSkillAdds(pages)
	if len(adds) == 0 {
		t.Fatal("found no bx add in the skill's code blocks")
	}
	for _, add := range adds {
		if !add.plain {
			errorf("%s: %q runs bx add as part of something else; show each bx add on its own line with a claim comment", add.where, add.command)
			continue
		}
		claims, note, ok := parseSkillClaims(add.comment)
		if !ok {
			errorf("%s: %q has no claim comment (# standing, # no approval, # needs approval, # refused, or <project>: <claim>; ..., optionally followed by (exit N), or by (<error code>) after refused)", add.where, add.command)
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
			g := newSkillGateway(t, exampleYAML, cf)
			command := strings.ReplaceAll(skillPlaceholders.Replace(add.command), "<name>", g.agentName)
			command = strings.ReplaceAll(command, skillStoredHolder, g.storedRef)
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
				errorf("%s: %q: bx add refuses its arguments: %s", add.where, add.command, msg)
				break
			}
			if cmd.help || cmd.jsonSource != "" {
				errorf("%s: %q sends no request built from its arguments", add.where, add.command)
				break
			}
			got := g.add(t, cmd)
			label := ""
			if project != "" {
				label = " (" + project + ")"
			}
			switch {
			case got.claim != want:
				errorf("%s: %q%s claims %q, but the usual policy gives %q %s", add.where, add.command, label, want, got.claim, got.why)
			case got.claim == claimRefused && got.code != note.code:
				// A typo in a pair is refused too, but as invalid_pairs, not
				// by policy.
				errorf("%s: %q%s is refused as %s, but the claim says %s: %s", add.where, add.command, label, got.code, note.code, got.why)
			case note.exit >= 0 && got.exit != note.exit:
				errorf("%s: %q%s notes (exit %d), but bx add exits %d", add.where, add.command, label, note.exit, got.exit)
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
// shows against examples/baxter.yaml.
func TestSkillAddClaims(t *testing.T) {
	t.Parallel()
	checkSkillAddClaims(t, skillDir, t.Errorf)
}

// A claim that the policy contradicts, a gw add without a claim, a gw add
// the claim check cannot run, and Markdown the skill reader does not support,
// fail with the matching complaint.
func TestSkillAddClaimsCatchesWrongClaims(t *testing.T) {
	t.Parallel()
	const (
		mismatch       = "but the usual policy gives"
		noClaim        = "has no claim comment"
		noProject      = "want one claim or one per project"
		notPlain       = "runs bx add as part of something else"
		badArgs        = "bx add refuses its arguments"
		refusedThenRun = "is refused, but its code block goes on"
		unsupported    = "unsupported Markdown"
		wrongExit      = "but bx add exits"
		wrongCode      = "is refused as"
	)
	for _, tc := range []struct {
		name, page, want string
	}{
		// The first github.md example at 8d21e98: PR write needs a human.
		{"pr write claimed free", "```sh\nbx add github:pull-requests:write=OWNER/REPO 'github:contents:write=OWNER/REPO@agent/<name>/*' \\\n  github:contents:read=OWNER/REPO   # no approval\n```\n", mismatch},
		{"no claim", "```sh\nbx add github:contents:read=OWNER/REPO\n```\n", noClaim},
		{"unknown claim", "```sh\nbx add github:contents:read=OWNER/REPO # approval-free\n```\n", noClaim},
		{"missing project", "```sh\nbx add hcloud:read=<project> # staging: standing\n```\n", noProject},
		{"refused pair", "```sh\nbx add 'github:contents:write=OWNER/REPO@tag:v*' # needs approval\n```\n", mismatch},
		{"approval-free claimed pending", "```sh\nbx add github:contents:read=OWNER/REPO # needs approval\n```\n", mismatch},
		{"standing claimed granted", "```sh\nbx add github:contents:read=OWNER/REPO # no approval\n```\n", mismatch},
		{"grant with terms claimed standing", "```sh\nbx add github:contents:read=OWNER/REPO --lifetime 30m # standing\n```\n", mismatch},
		{"staging write claimed", "```sh\nbx add hcloud:write=<project> # needs approval\n```\n", mismatch},
		// Review of 8d78ec8: lines that do more than run bx add went unchecked.
		{"chained", "```sh\ncd REPO && bx add github:pull-requests:write=OWNER/REPO   # no approval\n```\n", notPlain},
		{"env prefix", "```sh\nFOO=1 bx add github:pull-requests:write=OWNER/REPO   # no approval\n```\n", notPlain},
		{"quoted in output", "```\nrejected (run: bx add 'github:contents:write=OWNER/REPO@feat/x')\n```\n", notPlain},
		// Review of 8d78ec8: flag values were not checked.
		{"lifetime over a year", "```sh\nbx add github:contents:read=OWNER/REPO --lifetime 400d   # no approval\n```\n", mismatch},
		{"zero redemptions", "```sh\nbx add github:contents:read=OWNER/REPO --max-redemptions 0   # no approval\n```\n", badArgs},
		// Review of 8d78ec8: an indented fence hid its block.
		{"fence in a list item", "1. Ask for PR write:\n\n   ```sh\n   bx add github:pull-requests:write=OWNER/REPO   # no approval\n   ```\n", mismatch},
		{"tilde fence", "~~~sh\nbx add github:pull-requests:write=OWNER/REPO   # no approval\n~~~\n", mismatch},
		// Review of 8d78ec8: pasted blocks went on after a refused bx add.
		{"refused then used", "```sh\nbx add 'github:contents:write=OWNER/REPO@tag:v*'   # refused\nbx wait\nbx git push origin v1\n```\n", refusedThenRun},
		// Review of 75dc387: code the fence reader did not recognise was
		// skipped.
		{"blockquote fence", "> ```sh\n> bx add github:pull-requests:write=OWNER/REPO   # no approval\n> bx frobnicate --now\n> ```\n", unsupported},
		{"indented block", "Ask for PR write:\n\n    bx add github:pull-requests:write=OWNER/REPO   # no approval\n", unsupported},
		{"HTML comment", "<!--\n```sh\nbx add github:pull-requests:write=OWNER/REPO   # no approval\n```\n-->\n", unsupported},
		// Review of 75dc387: bx add by path or inside another command.
		{"relative path", "```sh\n./bx add github:pull-requests:write=OWNER/REPO   # no approval\n```\n", notPlain},
		{"command substitution", "```sh\necho \"$(bx add github:pull-requests:write=OWNER/REPO)\"   # no approval\n```\n", notPlain},
		{"quoted script", "```sh\nsh -c 'bx add github:pull-requests:write=OWNER/REPO'   # no approval\n```\n", notPlain},
		// Review of 75dc387: a continuation past the block hid the bx add.
		{"continuation past the block", "```sh\nbx add github:pull-requests:write=OWNER/REPO \\\n```\n", unsupported},
		// Review of 75dc387: notes were free text and refusals unspecific.
		{"wrong exit note", "```sh\nbx add github:contents:read=OWNER/REPO   # standing (exit 10)\n```\n", wrongExit},
		{"free-text note", "```sh\nbx add github:contents:read=OWNER/REPO   # no approval (usually)\n```\n", noClaim},
		{"unknown code note", "```sh\nbx add 'github:contents:write=OWNER/REPO@tag:v*'   # refused (not_a_code)\n```\n", noClaim},
		{"code note on a grant", "```sh\nbx add github:contents:read=OWNER/REPO   # no approval (invalid_pairs)\n```\n", noClaim},
		{"typo refused", "```sh\nbx add hcloud:read=stagin   # refused\n```\n", wrongCode},
		{"wrong refusal code", "```sh\nbx add 'github:contents:write=OWNER/REPO@tag:v*'   # refused (invalid_pairs)\n```\n", wrongCode},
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
				errs = append(errs, fmt.Sprintf(format, args...))
			})
			if !slices.ContainsFunc(errs, func(f string) bool { return strings.Contains(f, tc.want) }) {
				t.Errorf("%q: got complaints %q, want one containing %q", tc.page, errs, tc.want)
			}
		})
	}
}
