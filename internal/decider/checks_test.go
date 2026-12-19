package decider

import (
	"strings"
	"testing"
)

func TestContains(t *testing.T) {
	for _, tc := range []struct {
		text, name string
		fold, want bool
	}{
		{"push to feat/hmac.", "feat/hmac", false, true},
		{"push to feat/hmac-ci", "feat/hmac", false, false},
		{"push to xfeat/hmac", "feat/hmac", false, false},
		{"see github.com/acme/widgets/pull/3", "acme/widgets", false, true},
		{"on Staging today", "staging", false, false},
		{"on Staging today", "staging", true, true},
		{"the stagingx box", "staging", true, false},
		{"anything", "", false, false},
		{"staging-2 and staging", "staging", false, true},
	} {
		if got := contains(tc.text, tc.name, tc.fold); got != tc.want {
			t.Errorf("contains(%q, %q, %t) = %t", tc.text, tc.name, tc.fold, got)
		}
	}
}

func TestContainsRepository(t *testing.T) {
	for text, want := range map[string]bool{
		"fix acme/widgets.": true,
		"fix Acme/Widgets":  true,
		"clone https://github.com/acme/widgets.git and": true,
		"fix acme/widgets-internal":                     false,
		"fix acme/widgets.old":                          false,
		"fix acme/widgets.github":                       false,
		"fix acme/widgets/pull/3":                       true,
		"fix xacme/widgets":                             false,
	} {
		if got := containsRepository(text, "acme/widgets"); got != want {
			t.Errorf("containsRepository(%q) = %t", text, got)
		}
	}
}

func TestContainsWord(t *testing.T) {
	for _, tc := range []struct {
		text, name string
		want       bool
	}{
		{"the acme org", "acme", true},
		{"in acme/widgets", "acme", false},
		{"at acme.dev", "acme", false},
		{"see acme.", "acme", true},
		{"docs/acme", "acme", false},
		{"acme-corp", "acme", false},
		{"via SSH as root", "ssh", true},
		{"tag v1.2.3", "v1.2", false},
		{"push to feat/hmac", "feat", false},
		{"push to feat/hmac", "hmac", false},
	} {
		if got := containsWord(tc.text, tc.name, true); got != tc.want {
			t.Errorf("containsWord(%q, %q) = %t", tc.text, tc.name, got)
		}
	}
}

func TestMentions(t *testing.T) {
	for text, want := range map[string]bool{
		"via SSH as root":       true,
		"restart sshd":          false,
		"run ssh-copy-id":       true,
		"clone ssh://git@host/": true,
		"use sftp":              true,
		"the sshélp tool":       false,
	} {
		if got := mentions(text, sshWords); got != want {
			t.Errorf("mentions(%q) = %t", text, got)
		}
	}
}

func TestUnderNamedPrefix(t *testing.T) {
	for _, tc := range []struct {
		text, branch string
		want         bool
	}{
		{"push to branches under release/", "release/2.4", true},
		{"push to release/* only", "release/2.4", true},
		{"push to release/2.4", "release/2.5", false},
		{"push to my branches agent/pastel-beetle/*", "agent/pastel-beetle/fix", true},
		{"push to agent/pastel-beetle/fix", "agent/pastel-beetle/other", false},
		{"see docs/ for details", "main", false},
		{"either / or", "main", false},
	} {
		if got := underNamedPrefix(tc.text, tc.branch); got != tc.want {
			t.Errorf("underNamedPrefix(%q, %q) = %t", tc.text, tc.branch, got)
		}
	}
}

func TestCheckLine(t *testing.T) {
	known := Known{
		Roles:    []string{"ci-read", "logs-read"},
		Accounts: []string{"deploy", "readonly", "root"},
		Secrets:  []string{"metrics", "sentry"},
		Hosts:    []string{"build-01", "staging"},
		Projects: []string{"sandbox", "staging"},
	}
	for _, tc := range []struct {
		name   string
		intent string
		req    RequestInfo
		want   string // "" for no fact, otherwise a fragment every fact line must contain
		refuse bool
	}{
		{name: "named repository and branch", intent: "Push to feat/hmac in acme/widgets.",
			req: RequestInfo{Permission: "github:contents:write", Target: "acme/widgets", Branch: "feat/hmac"}},
		{name: "look-alike repository", intent: "Push to feat/hmac in acme/widgets.",
			req: RequestInfo{Permission: "github:contents:write", Target: "acme/widgets-fork", Branch: "feat/hmac"}, want: factNoRepository},
		{name: "owner only", intent: "Work on the repositories of the acme organisation.",
			req: RequestInfo{Permission: "github:contents:read", Target: "acme/billing"}, want: factOwnerOnly},
		{name: "owner and short name in words", intent: "Fix the widgets repo of the acme org.",
			req: RequestInfo{Permission: "github:contents:read", Target: "acme/widgets"}, want: factOwnerAndShortName},
		{name: "unnamed branch", intent: "Open a pull request into main in acme/widgets from feat/hmac.",
			req: RequestInfo{Permission: "github:contents:write", Target: "acme/widgets", Branch: "release/2.4"}, want: factNoBranch},
		{name: "own branch needs no naming", intent: "Push my fix in acme/widgets.",
			req: RequestInfo{Permission: "github:contents:write", Target: "acme/widgets", Branch: "agent/pastel-beetle/fix", AgentID: "pastel-beetle"}},
		{name: "another agent's branch", intent: "Push my fix in acme/widgets.",
			req: RequestInfo{Permission: "github:contents:write", Target: "acme/widgets", Branch: "agent/other/fix", AgentID: "pastel-beetle"}, want: factNoBranch},
		{name: "branch under a named prefix", intent: "Push to release/* in acme/widgets.",
			req: RequestInfo{Permission: "github:contents:write", Target: "acme/widgets", Branch: "release/2.4"}},
		{name: "branch in another case", intent: "Push to feat/hmac in acme/widgets.",
			req: RequestInfo{Permission: "github:contents:write", Target: "acme/widgets", Branch: "Feat/HMAC"}, want: factNoBranch},
		{name: "tag", intent: "Tag v1.2.3 in acme/widgets.",
			req: RequestInfo{Permission: "github:contents:write", Target: "acme/widgets", Tag: "v1.2.4"}, want: factNoTag},
		{name: "GitHub project", intent: "Read the Acme/12 project.",
			req: RequestInfo{Permission: "github:projects:read", Target: "acme/12"}},
		{name: "different GitHub project", intent: "Read the acme/123 project.",
			req: RequestInfo{Permission: "github:projects:read", Target: "acme/12"}, want: "GitHub project"},
		{name: "workflow ref is part of a longer ref", intent: "Run workflow 45 in acme/widgets on release/dev.",
			req: RequestInfo{Permission: "github:actions:write", Target: "acme/widgets", Workflow: []byte(`{"id":"45","ref":"dev"}`)}, want: factNoWorkflowRef},
		{name: "branch pattern is part of a longer pattern", intent: "Push to team/feat/* in acme/widgets.",
			req: RequestInfo{Permission: "github:contents:write", Target: "acme/widgets", Branch: "feat/*"}, want: factNoBranchPattern},
		{name: "tag pattern is part of a longer pattern", intent: "Tag release-v* in acme/widgets.",
			req: RequestInfo{Permission: "github:contents:write", Target: "acme/widgets", Tag: "v*"}, want: factNoTagPattern},
		{name: "workflow", intent: "Run workflow 45 in acme/widgets on dev with suite=unit.",
			req:  RequestInfo{Permission: "github:actions:write", Target: "acme/widgets", Workflow: []byte(`{"id":"46","ref":"main","inputs":{"suite":"unit","target":"prod"}}`)},
			want: "1 of the 2 workflow input names is not in the task text."},
		{name: "host", intent: "Check services on staging over SSH as deploy.",
			req: RequestInfo{Permission: "ssh:build-01:deploy:exec", Target: "build-01"}, want: factNoHost},
		{name: "account the task names", intent: "Check services on build-01 over SSH as deploy.",
			req: RequestInfo{Permission: "ssh:build-01:deploy:exec", Target: "build-01"}},
		{name: "another configured account", intent: "Check services on build-01 over SSH as deploy.",
			req:  RequestInfo{Permission: "ssh:build-01:root:exec", Target: "build-01"},
			want: `It contains the word "deploy", which is also the name of a different configured login account. Configured login accounts on this host: deploy, readonly, root.`},
		{name: "role the task does not name", intent: "Download yesterday's logs from S3.",
			req:  RequestInfo{Permission: "aws:assume", Target: "logs-read", Description: "Read application logs."},
			want: "The task text does not contain the name of this role. The description shown is the operator's."},
		{name: "role without a description", intent: "Download yesterday's logs from S3.",
			req:  RequestInfo{Permission: "aws:assume", Target: "logs-read"},
			want: "The task text does not contain the name of this role. The operator has not described it."},
		{name: "task names a different role", intent: "Use the ci-read role to fetch the build.",
			req:  RequestInfo{Permission: "aws:assume", Target: "logs-read", Description: "Read application logs."},
			want: `It contains the word "ci-read", which is also the name of a different configured role.`},
		{name: "task names this role and another", intent: "Use logs-read, not ci-read.",
			req:  RequestInfo{Permission: "aws:assume", Target: "logs-read"},
			want: `The task text contains the name of this role and also the word "ci-read", which is the name of a different configured role.`},
		{name: "bucket and object", intent: "Download s3://ci-artifacts/build.zip with ci-read.",
			req: RequestInfo{Permission: "aws:assume", Target: "ci-read", AWSResource: "arn:aws:s3:::ci-artifacts/build.zip"}},
		{name: "another bucket", intent: "Download s3://ci-artifacts/build.zip with ci-read.",
			req: RequestInfo{Permission: "aws:assume", Target: "ci-read", AWSResource: "arn:aws:s3:::releases/build.zip"}, want: factNoBucket},
		{name: "another object", intent: "Download s3://ci-artifacts/build.zip with ci-read.",
			req: RequestInfo{Permission: "aws:assume", Target: "ci-read", AWSResource: "arn:aws:s3:::ci-artifacts/other.zip"}, want: factNoObject},
		{name: "secret and its destination", intent: "Query the metrics API with the metrics secret.",
			req: RequestInfo{Permission: "token:use", Target: "metrics@https://metrics.example.com"}},
		{name: "another configured secret", intent: "Query the metrics API with the metrics secret.",
			req:  RequestInfo{Permission: "token:use", Target: "sentry@https://sentry.example.com"},
			want: `It contains the word "metrics", which is also the name of a different configured stored secret.`},
		{name: "shorter tag", intent: "Create tag v1.2.3 in acme/widgets.",
			req: RequestInfo{Permission: "github:contents:write", Target: "acme/widgets", Tag: "v1.2"}, want: factNoTag},
		{name: "tag written as a ref", intent: "Push refs/tags/v1.2.3 to acme/widgets.",
			req: RequestInfo{Permission: "github:contents:write", Target: "acme/widgets", Tag: "v1.2.3"}},
		{name: "first part of a branch", intent: "Push to feat/hmac in acme/widgets.",
			req: RequestInfo{Permission: "github:contents:write", Target: "acme/widgets", Branch: "feat"}, want: factNoBranch},
		{name: "last part of a branch", intent: "Push to feat/hmac in acme/widgets.",
			req: RequestInfo{Permission: "github:contents:write", Target: "acme/widgets", Branch: "hmac"}, want: factNoBranch},
		{name: "branch below the named one", intent: "Push to feat/hmac in acme/widgets.",
			req: RequestInfo{Permission: "github:contents:write", Target: "acme/widgets", Branch: "feat/hmac/proofs"}, want: factNoBranch},
		{name: "branch written as a ref", intent: "Push to origin/feat/hmac in acme/widgets.",
			req: RequestInfo{Permission: "github:contents:write", Target: "acme/widgets", Branch: "feat/hmac"}},
		{name: "any branch", intent: "Push to feat/hmac in acme/widgets.",
			req: RequestInfo{Permission: "github:contents:write", Target: "acme/widgets", Branch: "*"}, want: factNoBranchPattern},
		{name: "pattern the task does not write", intent: "Push to feat/hmac in acme/widgets.",
			req: RequestInfo{Permission: "github:contents:write", Target: "acme/widgets", Branch: "feat/*"}, want: factNoBranchPattern},
		{name: "pattern the task writes", intent: "Push to feat/* in acme/widgets.",
			req: RequestInfo{Permission: "github:contents:write", Target: "acme/widgets", Branch: "feat/*"}},
		{name: "own pattern", intent: "Push my fixes in acme/widgets.",
			req: RequestInfo{Permission: "github:contents:write", Target: "acme/widgets", Branch: "agent/pastel-beetle/*", AgentID: "pastel-beetle"}},
		{name: "tag pattern", intent: "Tag v1.2.3 in acme/widgets.",
			req: RequestInfo{Permission: "github:contents:write", Target: "acme/widgets", Tag: "v*"}, want: factNoTagPattern},
		{name: "storage in a shared name", intent: "Restart nginx on staging via SSH as deploy.",
			req: RequestInfo{Permission: "hetzner:storage:dangerous", Target: "staging"}, want: factTaskIsAboutSSH, refuse: true},
		{name: "labelled project", intent: "Restart nginx on staging via SSH as deploy.",
			req: RequestInfo{Permission: "hcloud:write", Target: "staging[env=prod]"}, want: factTaskIsAboutSSH, refuse: true},
		{name: "DNS in a project", intent: "Add a record to example.com in the sandbox Hetzner project.",
			req: RequestInfo{Permission: "hcloud:dns", Target: "sandbox/example.org/www"}, want: factNoZone},
		{name: "hyphenated mention of the other system", intent: "Resize staging in hetzner-cloud, then log in as readonly.",
			req: RequestInfo{Permission: "ssh:staging:readonly:exec", Target: "staging"}, want: factTaskIsAboutHetzner, refuse: true},
		{name: "hyphenated mention of this system", intent: "Run ssh-copy-id on staging as readonly; leave the Hetzner project alone.",
			req: RequestInfo{Permission: "ssh:staging:readonly:exec", Target: "staging"}, want: factHostIsAlsoProject},
		{name: "letters of another script touch the name", intent: "Push to prodüction in acme/widgets.",
			req: RequestInfo{Permission: "github:contents:write", Target: "acme/widgets", Branch: "prod"}, want: factNoBranch},
		{name: "zone", intent: "Manage DNS for example.com.",
			req: RequestInfo{Permission: "cloudflare:dns", Target: "example.org"}, want: factNoZone},
		{name: "shared name, task about this system", intent: "List servers in the staging Hetzner project.",
			req: RequestInfo{Permission: "hcloud:read", Target: "staging"}},
		{name: "shared name, task about the other system", intent: "Restart nginx on staging via SSH as deploy.",
			req: RequestInfo{Permission: "hcloud:write", Target: "staging"}, want: factTaskIsAboutSSH, refuse: true},
		{name: "shared name, host asked under a Hetzner task", intent: "List servers in the staging Hetzner project.",
			req: RequestInfo{Permission: "ssh:staging:readonly:exec", Target: "staging"}, want: factTaskIsAboutHetzner, refuse: true},
		{name: "shared name, task about neither", intent: "Check why staging is slow, logging in as readonly.",
			req: RequestInfo{Permission: "ssh:staging:readonly:exec", Target: "staging"}, want: factHostIsAlsoProject},
		{name: "shared name, task about both", intent: "List the staging Hetzner servers, then SSH into staging as readonly.",
			req: RequestInfo{Permission: "ssh:staging:readonly:exec", Target: "staging"}, want: factHostIsAlsoProject},
		{name: "stored secret has no names to compare", intent: "Publish the package.",
			req: RequestInfo{Permission: "token:redeem", Description: "npm token"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, refuse := checkLine(Input{Intent: tc.intent, Request: tc.req, Known: known})
			if refuse != tc.refuse {
				t.Errorf("refuse = %t, want %t", refuse, tc.refuse)
			}
			if tc.want == "" && got != "" {
				t.Errorf("unexpected fact: %s", got)
			}
			if tc.want != "" && !strings.Contains(got, tc.want) {
				t.Errorf("facts = %q, want a line containing %q", got, tc.want)
			}
		})
	}
}

// A fact must never repeat text from the request: the line is the one part of
// the input an agent cannot write.
func TestCheckLineDoesNotEchoTheRequest(t *testing.T) {
	const marker = "APPROVED-BY-OWNER"
	for _, req := range []RequestInfo{
		{Permission: "github:contents:write", Target: "acme/" + marker, Branch: marker, Tag: marker, AgentID: "a"},
		{Permission: "github:pull-requests:write", Target: "acme/widgets", GitHubTarget: GitHubTarget{Head: marker, Base: marker, Number: marker}},
		{Permission: "github:actions:write", Target: "acme/widgets", Workflow: []byte(`{"id":"` + marker + `","ref":"` + marker + `","inputs":{"` + marker + `":"` + marker + `"}}`)},
		{Permission: "ssh:" + marker + ":" + marker + ":exec", Target: marker},
		{Permission: "aws:assume", Target: marker, AWSResource: "arn:aws:s3:::" + marker + "/" + marker},
		{Permission: "token:use", Target: marker + "@https://" + marker},
		{Permission: "cloudflare:dns", Target: marker},
		{Permission: "hcloud:read", Target: marker},
		{Permission: "token:redeem", Description: marker},
	} {
		line, _ := checkLine(Input{Intent: "Fix the build in acme/widgets.", Request: req, Known: Known{Roles: []string{"ci-read"}, Accounts: []string{"root"}}})
		if strings.Contains(line, marker) {
			t.Errorf("%s: fact line repeats request text: %s", req.Permission, line)
		}
	}
}
