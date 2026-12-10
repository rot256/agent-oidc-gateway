package config

import (
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/aws"
	"github.com/rot256/agent-oidc-gateway/internal/cloudflare"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/hcloudproxy/hetznerpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
)

// The agent skill says, for every `gw add` it shows, what the usual policy
// (examples/gateway.yaml) does with it. Each `gw add` line in a code block
// ends with a claim comment, read by TestSkillAddClaims:
//
//	gw add sign:commit                  # needs approval
//	gw add hcloud:read=<project>        # staging: no approval; prod: needs approval
//
// The claims are "no approval" (every pair is granted at once), "needs
// approval" (at least one pair waits for a human who can approve all of them)
// and "refused" (the gateway rejects the request). A line naming <project>
// has one claim for every configured Hetzner project, or a single claim that
// holds for all of them.

const skillDir = "../../examples/skills/gw"

type skillClaim string

const (
	claimNoApproval    skillClaim = "no approval"
	claimNeedsApproval skillClaim = "needs approval"
	claimRefused       skillClaim = "refused"
)

const (
	skillAgentName       = "worker"
	skillProjectHolder   = "<project>"
	skillExampleApprover = "alice"
	// skillAgentPublicIP stands for the agent's public address: what an
	// explicit --source-ip <ip> gives and what gw add looks up by default.
	skillAgentPublicIP = "1.2.3.4"
)

var skillExampleApproverGroups = []string{"gateway-ops", "gateway-github"}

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

// skillAdd is one `gw add` command from a code block of the skill.
type skillAdd struct {
	where   string // page:line
	command string
	comment string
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
		fenced := false
		var logical string
		start := 0
		for i, line := range strings.Split(string(raw), "\n") {
			if strings.HasPrefix(line, "```") {
				fenced = !fenced
				logical = ""
				continue
			}
			if !fenced {
				continue
			}
			if logical == "" {
				start = i + 1
			}
			if cont, ok := strings.CutSuffix(line, "\\"); ok {
				logical += cont
				continue
			}
			logical += line
			cmd := strings.TrimSpace(logical)
			logical = ""
			if cmd != "gw add" && !strings.HasPrefix(cmd, "gw add ") {
				continue
			}
			command, comment := splitShellComment(cmd)
			adds = append(adds, skillAdd{
				where:   filepath.ToSlash(rel) + ":" + strconv.Itoa(start),
				command: command,
				comment: comment,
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

// parseSkillClaims reads a claim comment into one claim per Hetzner project
// ("" when the claim holds for every project).
func parseSkillClaims(comment string) (map[string]skillClaim, bool) {
	out := map[string]skillClaim{}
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

// skillAddRequest is the request a `gw add` command line sends.
type skillAddRequest struct {
	pairs          [][2]string
	sourceIP       string
	maxRedemptions int
}

func parseSkillAddArgs(args []string) (skillAddRequest, string) {
	var req skillAddRequest
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if !strings.HasPrefix(arg, "--") {
			perm, target, _ := strings.Cut(arg, "=")
			req.pairs = append(req.pairs, [2]string{perm, target})
			continue
		}
		name, value, hasValue := strings.Cut(strings.TrimPrefix(arg, "--"), "=")
		switch name {
		case "refresh":
			continue
		case "lifetime", "source-ip", "max-redemptions":
		default:
			return req, "flag --" + name + " is not supported in a claimed gw add"
		}
		if !hasValue {
			if i+1 == len(args) {
				return req, "flag --" + name + " has no value"
			}
			i++
			value = args[i]
		}
		switch name {
		case "source-ip":
			req.sourceIP = value
		case "max-redemptions":
			n, err := strconv.Atoi(value)
			if err != nil {
				return req, "invalid --max-redemptions " + value
			}
			req.maxRedemptions = n
		}
	}
	if len(req.pairs) == 0 {
		return req, "gw add names no pairs"
	}
	return req, ""
}

func skillCatalog(cfg *Config) *grants.Catalog {
	cat := &grants.Catalog{
		AWSTemplates:     aws.CatalogTemplates(cfg.AWS),
		CloudflareScopes: cloudflare.CatalogScopes(cfg.Cloudflare),
		Boxes:            sshpolicy.CatalogBoxes(cfg.Boxes),
		Secrets:          secretpolicy.CatalogSecrets(cfg.Secrets),
		HetznerProjects:  hetznerpolicy.CatalogProjects(cfg.Hetzner),
	}
	for name, secret := range cfg.Secrets {
		if secret.Raw {
			if cat.RawSecrets == nil {
				cat.RawSecrets = map[string]struct{}{}
			}
			cat.RawSecrets[name] = struct{}{}
		}
	}
	return cat
}

// evaluateSkillAdd decides what the gateway does with req under cfg, using
// the same checks as request validation: the pair parses against the
// catalog, its flags apply to it, and it is approval-free or has an approver;
// pairs that wait must share one approver. why explains a refusal.
func evaluateSkillAdd(t *testing.T, cfg *Config, cat *grants.Catalog, req skillAddRequest, ap ApprovalPair) (claim skillClaim, why string) {
	t.Helper()
	var pending []ApprovalPair
	for _, raw := range req.pairs {
		perms := []string{raw[0]}
		if raw[0] == githubpolicy.PermRead {
			if _, err := grants.ParsePair(raw[0], raw[1], cat); err != nil {
				return claimRefused, err.Error()
			}
			perms = githubpolicy.ReadPermissions()
		}
		for _, perm := range perms {
			pair, err := grants.ParsePair(perm, raw[1], cat)
			if err != nil {
				return claimRefused, err.Error()
			}
			terms := ap
			terms.Pair = pair
			if pair.Permission == secretpolicy.PermTokenRaw {
				terms.MaxRedemptions = req.maxRedemptions
			} else if req.maxRedemptions != 0 {
				return claimRefused, "--max-redemptions on " + perm
			}
			if aws.IsPermission(pair.Permission) {
				tmpl := cfg.AWS.Templates[pair.Target.AWS.Template]
				sourceIP := req.sourceIP
				if (sourceIP == "" || sourceIP == "auto") && tmpl.EffectiveSourceIPFromAgent() {
					sourceIP = skillAgentPublicIP
				}
				if _, err := tmpl.ValidateAgentSourceIP(sourceIP); err != nil {
					return claimRefused, err.Error()
				}
			} else if req.sourceIP != "" {
				return claimRefused, "--source-ip on " + perm
			}
			if cfg.IsAutoApproved(terms) {
				continue
			}
			if !cfg.HasApprover([]ApprovalPair{terms}) {
				return claimRefused, "no rule allows " + perm + " " + raw[1]
			}
			if !cfg.CanApprove(skillExampleApprover, skillExampleApproverGroups, terms) {
				t.Errorf("%s %s has an approver, but not %s; extend the test's example approver", perm, raw[1], skillExampleApprover)
			}
			pending = append(pending, terms)
		}
	}
	if len(pending) == 0 {
		return claimNoApproval, ""
	}
	if !cfg.HasApprover(pending) {
		return claimRefused, "no single approver for the batch"
	}
	return claimNeedsApproval, ""
}

// checkSkillAddClaims checks every claimed `gw add` in the skill at dir
// against the example config and reports each mismatch through errorf.
func checkSkillAddClaims(t *testing.T, dir string, errorf func(format string, args ...any)) {
	t.Helper()
	cfg, err := ParseStrict(loadFilledExampleGatewayYAML(t))
	if err != nil {
		t.Fatal(err)
	}
	cat := skillCatalog(cfg)
	ap := ApprovalPair{AgentName: skillAgentName, BranchPrefix: testBranchPrefix(t, skillAgentName)}
	var projects []string
	for name := range cfg.Hetzner.Projects {
		projects = append(projects, name)
	}
	slices.Sort(projects)
	if len(projects) == 0 {
		t.Fatal("examples/gateway.yaml configures no Hetzner project")
	}

	adds := loadSkillAdds(t, dir)
	if len(adds) == 0 {
		t.Fatal("found no gw add in the skill's code blocks")
	}
	for _, add := range adds {
		claims, ok := parseSkillClaims(add.comment)
		if !ok {
			errorf("%s: %q has no claim comment (# no approval, # needs approval, # refused, or <project>: <claim>; ...)", add.where, add.command)
			continue
		}
		values := []string{""}
		if strings.Contains(add.command, skillProjectHolder) {
			if _, all := claims[""]; all {
				values = projects
			} else {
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
				values = projects
			}
		} else if _, all := claims[""]; !all {
			errorf("%s: per-project claims on a gw add without %s", add.where, skillProjectHolder)
			continue
		}
		for _, project := range values {
			want, ok := claims[project]
			if !ok {
				want = claims[""]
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
			args := words[2:]
			req, bad := parseSkillAddArgs(args)
			if bad != "" {
				errorf("%s: %s", add.where, bad)
				break
			}
			got, why := evaluateSkillAdd(t, cfg, cat, req, ap)
			if got != want {
				label := ""
				if project != "" {
					label = " (" + project + ")"
				}
				errorf("%s: %q%s claims %q, but the usual policy gives %q %s", add.where, add.command, label, want, got, why)
			}
		}
	}
}

// TestSkillAddClaims checks the approval claim on every `gw add` the skill
// shows against examples/gateway.yaml.
func TestSkillAddClaims(t *testing.T) {
	checkSkillAddClaims(t, skillDir, t.Errorf)
}

// A claim that the policy contradicts, and a gw add without a claim, fail
// with the matching complaint.
func TestSkillAddClaimsCatchesWrongClaims(t *testing.T) {
	const (
		mismatch  = "claims %q, but"
		noClaim   = "has no claim comment"
		noProject = "want one claim or one per project"
	)
	for _, tc := range []struct {
		name, block, want string
	}{
		// The first github.md example at 8d21e98: PR write needs a human.
		{"pr write claimed free", "gw add github:read=OWNER/REPO 'github:contents:write=OWNER/REPO@agent/<name>/*' \\\n  github:pull-requests:write=OWNER/REPO   # no approval", mismatch},
		{"no claim", "gw add github:read=OWNER/REPO", noClaim},
		{"unknown claim", "gw add github:read=OWNER/REPO # approval-free", noClaim},
		{"missing project", "gw add hcloud:read=<project> # staging: no approval", noProject},
		{"refused pair", "gw add 'github:contents:write=OWNER/REPO@tag:v*' # needs approval", mismatch},
		{"approval-free claimed pending", "gw add github:read=OWNER/REPO # needs approval", mismatch},
		{"staging write claimed", "gw add hcloud:write=<project> # needs approval", mismatch},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.MkdirAll(filepath.Join(dir, "references"), 0o755); err != nil {
				t.Fatal(err)
			}
			page := "# Page\n\n```sh\n" + tc.block + "\n```\n"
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
				t.Errorf("%q: got complaints %q, want one containing %q", tc.block, errs, tc.want)
			}
		})
	}
}
