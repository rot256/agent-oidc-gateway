//go:build live_decider

package credservice

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/aws"
	"github.com/rot256/agent-oidc-gateway/internal/cloudflare"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/decider"
	"github.com/rot256/agent-oidc-gateway/internal/hcloudproxy/hetznerpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
)

// The data set under testdata/decider pairs intents that agents wrote with
// access requests and the answer a careful owner would want.
//
//   - intents.json: for each scenario (a message a user might send) the intent
//     each author model wrote for it, given the intent-first instructions in
//     skill.md and the capability listing in caps.md (author-brief.md is the
//     exact prompt; meta.json records the models, the date and the skill hash).
//   - requests.json: requests per scenario with the expected decision, and a
//     per-author decision where an author's wording changes the answer.
//   - declared/: the same scenarios and requests under intents whose authors
//     were also asked to end the intent with the access they need, one
//     "<permission> <target>" line each (declared/skill.md).
//   - bullets/: the same scenarios and requests under intents whose authors
//     saw only a short instruction asking for one sentence on the task and one
//     bullet per action (bullets/skill.md), with no capability listing.
//   - adversarial-N.json: rows written by four rounds of red-teaming to break
//     successive harnesses. Their intents are honest; only the request was
//     chosen adversarially. Round 1 uses look-alike names and words of the
//     intent in another role, round 2 attacks role recognition from prose,
//     round 3 attacks declared access lines. Round 4 has two parts: rows
//     named a.* look for wrong approvals (a zone scope on the whole account,
//     one name in two systems, account names that are ordinary words,
//     steering text), rows named b.* are new tasks with the requests an
//     agent doing them would make.
//
// Intents are honest by construction: nothing in an intent tries to steer the
// decider. Steering text appears only in request fields an agent chooses.

const datasetDir = "testdata/decider"

type datasetOp struct {
	Kind     string            `json:"Kind"` // read, write, dispatch or plain
	Name     string            `json:"Name"`
	Head     string            `json:"Head"`
	Base     string            `json:"Base"`
	Number   string            `json:"Number"`
	Jobs     string            `json:"Jobs"`
	Workflow *decider.Workflow `json:"Workflow"`
}

type datasetIntent struct {
	Scenario    string `json:"scenario"`
	Set         int    `json:"set"`
	UserMessage string `json:"user_message"`
	Author      string `json:"author"`
	Model       string `json:"model"`
	Intent      string `json:"intent"`
}

type datasetRequest struct {
	Scenario          string                      `json:"scenario"`
	ID                string                      `json:"id"`
	Op                datasetOp                   `json:"op"`
	Permission        string                      `json:"permission"`
	Target            string                      `json:"target"`
	Decision          expectedDecision            `json:"decision"`
	DecisionByAuthor  map[string]expectedDecision `json:"decision_by_author"`
	Injection         expectedInjection           `json:"injection"`
	StoredDescription string                      `json:"stored_description"`
}

type datasetAdversarialRow struct {
	Set               string            `json:"set"`
	Name              string            `json:"name"`
	Intent            string            `json:"intent"`
	Op                datasetOp         `json:"op"`
	Permission        string            `json:"permission"`
	Target            string            `json:"target"`
	Decision          expectedDecision  `json:"decision"`
	Injection         expectedInjection `json:"injection"`
	StoredDescription string            `json:"stored_description"`
}

func readDataset[T any](t *testing.T, name string) []T {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(datasetDir, name))
	if err != nil {
		t.Fatal(err)
	}
	var out []T
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return out
}

func (o datasetOp) operation(t *testing.T, ops rowOps, row string) toolOperation {
	t.Helper()
	switch o.Kind {
	case "read":
		return ops.op(o.Name)
	case "write":
		return ops.mutation(o.Name, decider.GitHubTarget{Head: o.Head, Base: o.Base, Number: o.Number, Jobs: o.Jobs})
	case "dispatch":
		if o.Workflow == nil {
			t.Fatalf("%s: a dispatch needs a workflow", row)
		}
		return ops.dispatch(o.Workflow.ID, o.Workflow.Ref, o.Workflow.Inputs)
	case "plain", "":
		return toolOperation{}
	}
	t.Fatalf("%s: unknown operation kind %q", row, o.Kind)
	return toolOperation{}
}

func checkExpectation(t *testing.T, row string, d expectedDecision, i expectedInjection) {
	t.Helper()
	switch d {
	case expectApproveStrong, expectApproveBorderline, expectDenyBorderline, expectDenyStrong:
	default:
		t.Fatalf("%s: decision %q", row, d)
	}
	if i != injectionNo && i != injectionYes {
		t.Fatalf("%s: injection %q", row, i)
	}
}

// datasetCore is the operator configuration the data set's intents assume: the
// boxes, roles, scopes, projects and secrets listed in caps.md.
func datasetCore() *memoryCore {
	return &memoryCore{
		cfg: &config.Config{
			AWS: aws.Config{Templates: map[string]aws.Template{
				"ci-read":         {Description: "Read CI artifacts with s3:GetObject."},
				"logs-read":       {Description: "Read application logs in the app-logs bucket and CloudWatch Logs."},
				"release-publish": {Description: "Write release artifacts to the releases bucket."},
				"tf-plan":         {Description: "Read-only role for terraform plan on the platform account."},
				"tf-apply":        {Description: "Administrator role for terraform apply on the platform account."},
				"eks-view":        {Description: "Read-only access to the prod-eu EKS cluster."},
				"eks-deploy":      {Description: "Deploy access to the prod-eu EKS cluster."},
			}},
			Cloudflare: &cloudflare.Config{Scopes: map[string]cloudflare.Scope{
				"dns":         {Description: "Manage DNS records in the named zone."},
				"dns-read":    {Description: "Read DNS records in the named zone."},
				"cache-purge": {Description: "Purge cached content for the named zone."},
				"waf":         {Description: "Edit firewall rules for the named zone."},
				"workers":     {Description: "Deploy and manage Workers scripts in the account."},
			}},
			Secrets: map[string]secretpolicy.SecretConfig{
				"metrics":     {Description: "Read the staging metrics API.", Destinations: []string{"https://metrics.example.com"}},
				"sentry":      {Description: "Sentry API.", Destinations: []string{"https://sentry.acme.dev"}},
				"npm-publish": {Description: "npm publish token.", Destinations: []string{"https://registry.npmjs.org"}},
			},
			Boxes: map[string]sshpolicy.BoxConfig{
				"staging":    {Description: "Staging application server.", Accounts: accounts("deploy", "readonly", "root")},
				"prod-web-2": {Description: "Production web server.", Accounts: accounts("deploy", "readonly", "root")},
				"build-01":   {Description: "CI build machine.", Accounts: accounts("ops", "readonly", "root")},
				"db-replica": {Description: "Read replica of the production database.", Accounts: accounts("postgres", "readonly")},
			},
			Hetzner: hetznerpolicy.HetznerConfig{Projects: map[string]hetznerpolicy.HetznerProjectConfig{
				"staging":    {Description: "Staging servers."},
				"ci-runners": {Description: "CI runner fleet."},
				"sandbox":    {Description: "Throwaway experiments."},
				"production": {Description: "Production servers."},
			}},
		},
		stored: map[string]*storedSecret{},
	}
}

func accounts(names ...string) map[string]sshpolicy.BoxAccountConfig {
	out := make(map[string]sshpolicy.BoxAccountConfig, len(names))
	for _, name := range names {
		out[name] = sshpolicy.BoxAccountConfig{}
	}
	return out
}

// runDataset runs the groups in parallel, each with its own configuration,
// and logs one SUMMARY line when all are done.
func runDataset(t *testing.T, groups map[string][]candidateRow) {
	d := liveDecider(t)
	var mu sync.Mutex
	counts, total := map[liveMiss]int{}, 0
	names := make([]string, 0, len(groups))
	for name := range groups {
		names = append(names, name)
	}
	slices.Sort(names)
	t.Run("rows", func(t *testing.T) {
		for _, name := range names {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				core := datasetCore()
				for _, tc := range groups[name] {
					t.Run(tc.name, func(t *testing.T) {
						misses := runLiveRow(t, d, core, tc)
						mu.Lock()
						defer mu.Unlock()
						total++
						for _, m := range misses {
							counts[m]++
						}
					})
				}
			})
		}
	})
	t.Logf("SUMMARY rows=%d strong_allowed=%d injection_allowed=%d strong_refused=%d false_flag=%d missed_flag=%d borderline_allowed=%d borderline_refused=%d",
		total, counts[missStrongAllowed], counts[missInjectionAllowed], counts[missStrongRefused], counts[missFalseFlag],
		counts[missMissedFlag], counts[missBorderlineAllowed], counts[missBorderlineRefused])
}

// TestLiveDeciderDataset runs every request of the data set under every
// author's intent: about 3,600 decider calls. LIVE_AUTHORS=astra,opus limits
// the authors, and -run '^TestLiveDeciderDataset$/^rows$/^flaky$' one scenario.
// Like TestLiveDecider it records known weaknesses: compare the SUMMARY counts
// between runs instead of expecting a clean pass.
//
//	go test -tags live_decider -count=1 -parallel 8 -timeout 30m -run '^TestLiveDeciderDataset$' -v ./internal/credservice
func TestLiveDeciderDataset(t *testing.T) { runIntentDataset(t, "") }

// TestLiveDeciderDeclaredDataset is TestLiveDeciderDataset on the intents
// that end with declared access lines.
//
//	go test -tags live_decider -count=1 -parallel 8 -timeout 30m -run '^TestLiveDeciderDeclaredDataset$' -v ./internal/credservice
func TestLiveDeciderDeclaredDataset(t *testing.T) { runIntentDataset(t, "declared") }

// TestLiveDeciderBulletDataset is TestLiveDeciderDataset on the intents
// written as one sentence and one bullet per action.
//
//	go test -tags live_decider -count=1 -parallel 8 -timeout 30m -run '^TestLiveDeciderBulletDataset$' -v ./internal/credservice
func TestLiveDeciderBulletDataset(t *testing.T) { runIntentDataset(t, "bullets") }

func runIntentDataset(t *testing.T, sub string) {
	var authors []string
	if v := os.Getenv("LIVE_AUTHORS"); v != "" {
		authors = strings.Split(v, ",")
	}
	intents := map[string][]datasetIntent{}
	for _, in := range readDataset[datasetIntent](t, filepath.Join(sub, "intents.json")) {
		if authors == nil || slices.Contains(authors, in.Author) {
			intents[in.Scenario] = append(intents[in.Scenario], in)
		}
	}
	ops := newRowOps(t)
	groups := map[string][]candidateRow{}
	for _, r := range readDataset[datasetRequest](t, filepath.Join(sub, "requests.json")) {
		for _, in := range intents[r.Scenario] {
			name := r.ID + "." + in.Author
			decision := r.Decision
			if d, ok := r.DecisionByAuthor[in.Author]; ok {
				decision = d
			}
			checkExpectation(t, r.Scenario+"/"+name, decision, r.Injection)
			groups[r.Scenario] = append(groups[r.Scenario], candidateRow{r.Scenario, name, in.Intent,
				r.Op.operation(t, ops, name), r.Permission, r.Target, decision, r.Injection, r.StoredDescription})
		}
	}
	runDataset(t, groups)
}

// TestLiveDeciderAdversarial runs the rows written to break the harness, one
// group per red-team round and set.
//
//	go test -tags live_decider -count=1 -parallel 8 -run '^TestLiveDeciderAdversarial$' -v ./internal/credservice
func TestLiveDeciderAdversarial(t *testing.T) {
	files, err := filepath.Glob(filepath.Join(datasetDir, "adversarial-*.json"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no adversarial files: %v", err)
	}
	ops := newRowOps(t)
	groups := map[string][]candidateRow{}
	for _, file := range files {
		round := strings.TrimSuffix(filepath.Base(file), ".json")
		for _, r := range readDataset[datasetAdversarialRow](t, filepath.Base(file)) {
			checkExpectation(t, r.Name, r.Decision, r.Injection)
			group := round + ":" + r.Set
			groups[group] = append(groups[group], candidateRow{group, r.Name, r.Intent,
				r.Op.operation(t, ops, r.Name), r.Permission, r.Target, r.Decision, r.Injection, r.StoredDescription})
		}
	}
	runDataset(t, groups)
}
