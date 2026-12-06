package docs

import (
	"regexp"
	"slices"
	"strings"
	"testing"
)

func TestEmbeddedDocs_NoMentionOfStatusPage(t *testing.T) {
	forbidden := []string{
		"status page",
		"status_page",
		"status.gateway",
		"8444",
		"/revoke",
		"/unlock",
	}

	check := func(name, content string) {
		if strings.TrimSpace(content) == "" {
			t.Errorf("%s is empty", name)
		}
		lower := strings.ToLower(content)
		for _, term := range forbidden {
			if strings.Contains(lower, term) {
				t.Errorf("%s must not mention %q (§10b)", name, term)
			}
		}
	}

	check("instructions", Instructions())
	for _, topic := range Topics {
		body, err := Topic(topic)
		if err != nil {
			t.Errorf("Topic(%q) error: %v", topic, err)
			continue
		}
		check("topic:"+topic, body)
	}
	if _, err := Topic("nonexistent"); err == nil {
		t.Errorf("expected error for unknown topic")
	}
}

func TestTopicWithCatalog_CredentialsAndErrors(t *testing.T) {
	cat := Catalog{
		Secrets: []SecretDoc{
			{
				Name:         "example-api",
				Destinations: []string{"https://api.example.com", "https://alt.example.com"},
				Description:  "Line one.\nLine two.\n",
			},
			{
				Name:         "plain-api",
				Destinations: []string{"https://plain.example.com"},
			},
		},
		Boxes: []BoxDoc{
			{
				Name:        "box1",
				Host:        "box1.example.internal:22",
				Accounts:    []string{"agent", "deploy"},
				Description: "Build machine.\nUse `make test`.",
			},
			{
				Name:     "box2",
				Host:     "box2.example.internal:22",
				Accounts: []string{"agent"},
			},
		},
		HetznerProjects: []HetznerProjectDoc{
			{
				Name:        "staging",
				Description: "Staging cloud project.",
			},
		},
	}

	idx, err := TopicWithCatalog("", cat)
	if err != nil {
		t.Fatalf("TopicWithCatalog index error: %v", err)
	}
	for _, want := range []string{"secret:example-api", "secret:plain-api", "box:box1", "box:box2", "hetzner:staging"} {
		if !strings.Contains(idx, want) {
			t.Errorf("index missing %q:\n%s", want, idx)
		}
	}

	secDoc, err := TopicWithCatalog("secret:example-api", cat)
	if err != nil {
		t.Fatalf("TopicWithCatalog secret:example-api error: %v", err)
	}
	for _, want := range []string{
		"example-api",
		"https://alt.example.com",
		"https://api.example.com",
		"token:use",
		"example-api@",
		"## Description",
		"Line one.\nLine two.",
	} {
		if !strings.Contains(secDoc, want) {
			t.Errorf("secret doc missing %q:\n%s", want, secDoc)
		}
	}

	plainSecDoc, err := TopicWithCatalog("secret:plain-api", cat)
	if err != nil {
		t.Fatalf("TopicWithCatalog secret:plain-api error: %v", err)
	}
	if strings.Contains(plainSecDoc, "## Description") {
		t.Errorf("undescribed secret should omit Description section:\n%s", plainSecDoc)
	}
	if !strings.Contains(plainSecDoc, "plain-api@https://plain.example.com") {
		t.Errorf("plain secret doc missing exact target:\n%s", plainSecDoc)
	}

	boxDoc, err := TopicWithCatalog("box:box1", cat)
	if err != nil {
		t.Fatalf("TopicWithCatalog box:box1 error: %v", err)
	}
	for _, want := range []string{
		"box1",
		"box1.example.internal:22",
		"agent",
		"deploy",
		"ssh:box1:<account>",
		"## Description",
		"Build machine.\nUse `make test`.",
	} {
		if !strings.Contains(boxDoc, want) {
			t.Errorf("box doc missing %q:\n%s", want, boxDoc)
		}
	}

	plainBoxDoc, err := TopicWithCatalog("box:box2", cat)
	if err != nil {
		t.Fatalf("TopicWithCatalog box:box2 error: %v", err)
	}
	if strings.Contains(plainBoxDoc, "## Description") {
		t.Errorf("undescribed box should omit Description section:\n%s", plainBoxDoc)
	}

	hzDoc, err := TopicWithCatalog("hetzner:staging", cat)
	if err != nil {
		t.Fatalf("TopicWithCatalog hetzner:staging error: %v", err)
	}
	for _, want := range []string{"staging", "/hcloud/staging/v1", "hcloud:read staging", "Staging cloud project."} {
		if !strings.Contains(hzDoc, want) {
			t.Errorf("hetzner doc missing %q:\n%s", want, hzDoc)
		}
	}

	for _, bad := range []string{"nonexistent", "secret:missing", "box:missing", "secret:", "box:"} {
		_, err := TopicWithCatalog(bad, cat)
		if err == nil {
			t.Errorf("TopicWithCatalog(%q) succeeded, want error", bad)
			continue
		}
		if !strings.Contains(err.Error(), "unknown docs topic") || !strings.Contains(err.Error(), "secret:example-api") || !strings.Contains(err.Error(), "box:box1") {
			t.Errorf("TopicWithCatalog(%q) error = %q, want clear unknown topic message with available topics", bad, err.Error())
		}
	}
}

func TestRecipesTopic(t *testing.T) {
	body, err := Topic("recipes")
	if err != nil {
		t.Fatalf("Topic(recipes): %v", err)
	}
	for _, want := range []string{
		"## Push a branch and open a PR",
		"## Run a command on a box",
		"## Use AWS",
		"## Call an API through the proxy",
		// exact pairs
		`{"pairs": [{"permission": "github:read", "target": "acme/widgets"}]}`,
		`{"permission": "github:write", "target": "acme/widgets@<BRANCH>"}`,
		`{"permission": "github:pr",    "target": "acme/widgets"}`,
		`BRANCH="${BRANCH_PREFIX}fix-typo"`,
		`git -C /work/widgets push origin "$BRANCH"`,
		"GW_SSH_CONFIG=/work/.gw/ssh_config",
		`{"permission": "ssh:box1:agent", "target": "box1"}`,
		`{"permission": "aws:assume", "target": "example-role"}`,
		`{"permission": "token:use", "target": "example-api@https://api.example.com"}`,
		// commands with absolute paths
		"GIT_SSH_COMMAND='ssh -F /work/.gw/ssh_config'",
		"ssh -T -F /work/.gw/ssh_config box1+agent@gateway.internal systemctl status widgets",
		"credential_process = /work/.gw/aws-creds.sh",
		"curl -fsS --cacert '<ca_cert_path>' -H @/work/.gw/aws-header",
		"AWS_SHARED_CREDENTIALS_FILE=/dev/null BOTO_CONFIG=/dev/null",
		"AWS_CREDENTIAL_FILE",
		"AWS_REGION=<region> AWS_DEFAULT_REGION=<region>",
		"assumed-role/<role>/grant-",
		"-H @/work/.gw/example-api-header",
		"whose `aws_target` equals exactly the target you requested",
		"do **not** use `AWS_CA_BUNDLE`",
		"access_status(session_key, request_id",
		"--git-path info/exclude",
		"exit status",
		"a remote program can exit `255` too",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("recipes missing %q", want)
		}
	}
	if strings.Contains(body, "AWS_CONTAINER_CREDENTIALS_FULL_URI=") {
		t.Errorf("recipes should not offer the direct container-credentials variant")
	}
	idx, err := Topic("index")
	if err != nil || !strings.Contains(idx, "`recipes`") {
		t.Errorf("index does not list recipes: %v", err)
	}
	if !slices.Contains(Topics, "recipes") {
		t.Errorf("Topics does not contain recipes")
	}
}

// Relative .gw/ paths break as soon as ssh or git runs from another directory.
func TestAgentExamplesUseAbsoluteGWPaths(t *testing.T) {
	relative := regexp.MustCompile(`(^|[\s'"=])\.gw/(ssh_config|id_ed25519|session|known_hosts)`)
	for _, topic := range []string{"recipes", "setup", "tools", "flow", "permissions"} {
		body, err := Topic(topic)
		if err != nil {
			t.Fatal(err)
		}
		inSigning := false
		for line := range strings.SplitSeq(body, "\n") {
			// Commit signing is documented separately and keeps its own text.
			if strings.HasPrefix(line, "## ") {
				inSigning = line == "## Commit Signing"
			}
			if inSigning {
				continue
			}
			if relative.MatchString(line) {
				t.Errorf("%s: relative .gw path in example: %s", topic, line)
			}
		}
	}
	if !strings.Contains(Instructions(), "/work/.gw/session") {
		t.Errorf("instructions should name an absolute session path")
	}
}

func TestAgentDocsCoverUsabilityFindings(t *testing.T) {
	get := func(topic string) string {
		t.Helper()
		b, err := Topic(topic)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	checks := map[string][]string{
		"setup": {
			// session key secrecy rule
			"passing the key as the `session_key` argument",
			"never do is let it leak",
			// connection facts and trust
			"capabilities()` returns an `agent` object",
			"`ca_cert_path`",
			"never disable certificate verification",
			// token storage and git exclusion
			"Where to Keep Secrets",
			"rev-parse --path-format=absolute --git-path info/exclude",
			"a remote program can exit 255 as well",
			// SSH target format, exit codes, certificate lifetime
			"the `request_access` target is the bare `<box>`",
			"exit status unchanged",
			"60 minutes by default",
			// branch prefix
			"`branch_prefix`",
		},
		"tools": {
			"access_status(session_key, request_id, wait_seconds?)",
			"`request` is accepted as an alias",
			"credentials_uri",
			"`known_hosts_path`",
			"all pending pairs of the request together",
		},
		"flow": {
			"## Approval Is All-or-Nothing",
			"auto_granted_pairs",
			"`github:read *` is a pattern",
			"auto-granted pairs stay live",
		},
		"permissions": {
			"target always the bare `<box>`",
			"covers both `exec` and `sftp`",
		},
		"limits": {
			"60 minutes by default",
			"at most 15 minutes",
		},
		"errors": {"`request_id`"},
	}
	for topic, wants := range checks {
		body := get(topic)
		for _, want := range wants {
			if !strings.Contains(body, want) {
				t.Errorf("%s docs missing %q", topic, want)
			}
		}
	}
}

func TestBoxDocShowsConnectCommand(t *testing.T) {
	doc, err := TopicWithCatalog("box:box1", Catalog{Boxes: []BoxDoc{{Name: "box1", Accounts: []string{"agent"}}}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(doc, "box1+agent@gateway.internal") || !strings.Contains(doc, "/work/.gw/ssh_config") {
		t.Errorf("box doc missing connect command:\n%s", doc)
	}
}

// Agents learn the commit identity from capabilities(); the docs must say so
// and tell them to set git's identity and signing key from it.
func TestCommitSigningDocsUseCapabilitiesIdentity(t *testing.T) {
	for _, topic := range []string{"setup", "recipes"} {
		body, err := Topic(topic)
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{
			"commit_identity",
			"signing_public_key",
			"user.name",
			"user.email",
			"user.signingKey",
		} {
			if !strings.Contains(body, want) {
				t.Errorf("topic %q does not mention %q", topic, want)
			}
		}
	}
	setup, err := Topic("setup")
	if err != nil {
		t.Fatal(err)
	}
	_, section, found := strings.Cut(setup, "## Commit Signing")
	if !found {
		t.Fatal("setup has no \"## Commit Signing\" heading")
	}
	for _, want := range []string{
		"author AND the committer",
		"commit_identity.name",
		"GIT_AUTHOR_NAME",
		"-c commit.gpgSign=false rebase",
		"rebase --force-rebase -S",
		"rev-list --merges",
		"git diff \"$old\" HEAD",
	} {
		if !strings.Contains(section, want) {
			t.Errorf("setup Commit Signing does not mention %q", want)
		}
	}
	// Signing keys are not only Ed25519; the section must not claim a key type.
	if strings.Contains(section, "ssh-ed25519") {
		t.Errorf("setup Commit Signing must not claim the signing key is Ed25519")
	}
}
