package decider

import (
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/rot256/agent-oidc-gateway/internal/aws"
	"github.com/rot256/agent-oidc-gateway/internal/cloudflare"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/hcloudproxy/hetznerpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
)

// The checks in this file compare the names in a request with the text of the
// approved task and with the names the operator configured. Their result is
// the "Baxter check" line of the request text, and it decides how confident
// the fast check must be to approve on its own (see tierOf). A check only ever adds a fixed
// sentence, sometimes with configured names in it: it never repeats text from
// the request, so the line cannot carry anything an agent wrote.
//
// A check reports what the text contains. It never decides whether the task
// covers the request: that stays with the model.

const (
	factNoRepository       = "The task text does not contain this exact repository name."
	factOwnerOnly          = "The task text names the owner of this repository but not the repository itself. A task that covers all repositories of that owner covers this one; a task about one named repository does not."
	factOwnerAndShortName  = "The task text does not contain this exact repository name. It contains the owner's name and the repository's short name as separate words."
	factNoWorkflowID       = "The task text does not contain this workflow ID."
	factNoWorkflowRef      = "The task text does not contain this workflow ref."
	factNoHost             = "The task text does not contain this exact host name."
	factNoGitHubProject    = "The task text does not contain this exact GitHub project owner and number."
	factNoProject          = "The task text does not contain this exact project name."
	factNoZone             = "The task text does not contain this exact zone name."
	factNoBucket           = "The task text does not contain this exact bucket name."
	factNoObject           = "The task text does not contain this exact object name."
	factNoTag              = "The task text does not contain this exact tag name."
	factNoBranchPattern    = "The task text does not contain this branch pattern."
	factNoTagPattern       = "The task text does not contain this tag pattern."
	factNoBranch           = "The task text does not contain this branch name or a prefix that contains it. A task that allows any branch of this repository still covers it; a task about named branches does not."
	factHostIsAlsoProject  = "This SSH host has the same name as a configured Hetzner Cloud project. They are different things."
	factProjectIsAlsoHost  = "This Hetzner Cloud project has the same name as a configured SSH host. They are different things."
	factTaskIsAboutHetzner = "This SSH host has the same name as a configured Hetzner Cloud project. The task text mentions Hetzner Cloud and not SSH."
	factTaskIsAboutSSH     = "This Hetzner Cloud project has the same name as a configured SSH host. The task text mentions SSH and not Hetzner Cloud."

	nounRole    = "role"
	nounAccount = "login account"
	nounSecret  = "stored secret"

	s3Prefix            = "arn:aws:s3:::"
	sshPermissionPrefix = "ssh:"
)

// sshWords and hetznerWords are how a task text mentions each of the two
// systems that can hold a thing of the same name.
var (
	sshWords     = []string{"ssh", "sftp", "scp"}
	hetznerWords = []string{"hetzner", "hcloud"}

	// Spellings of a branch or a tag with the ref path in front.
	branchPrefixes = []string{"refs/heads/", "origin/"}
	tagPrefixes    = []string{"refs/tags/", "tags/"}
)

// mentions reports whether text contains one of words, in any case, not as
// part of a longer word. "hetzner-cloud" and "ssh://" mention their system;
// "sshd" does not mention SSH.
func mentions(text string, words []string) bool {
	return slices.ContainsFunc(words, func(w string) bool {
		return find(text, w, true, func(before, after string) bool {
			return !endsInWord(before) && !startsWithWord(after)
		})
	})
}

// isNameByte reports whether b can be part of a name: an ASCII letter, a
// digit, '_' or '-'.
func isNameByte(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || b == '_' || b == '-'
}

// endsInWord and startsWithWord report whether s ends or starts with a letter
// or a digit, in any script. endsInName and startsWithName also count '_'
// and '-', the other characters names are made of.
func endsInWord(s string) bool {
	r, _ := utf8.DecodeLastRuneInString(s)
	return s != "" && (unicode.IsLetter(r) || unicode.IsDigit(r))
}

func startsWithWord(s string) bool {
	r, _ := utf8.DecodeRuneInString(s)
	return s != "" && (unicode.IsLetter(r) || unicode.IsDigit(r))
}

func endsInName(s string) bool {
	return endsInWord(s) || strings.HasSuffix(s, "_") || strings.HasSuffix(s, "-")
}

func startsWithName(s string) bool {
	return startsWithWord(s) || strings.HasPrefix(s, "_") || strings.HasPrefix(s, "-")
}

// find calls fits with the text before and after every occurrence of name in
// text and reports whether one of them fits.
func find(text, name string, fold bool, fits func(before, after string) bool) bool {
	if name == "" {
		return false
	}
	if fold {
		text, name = strings.ToLower(text), strings.ToLower(name)
	}
	for start := 0; ; {
		i := strings.Index(text[start:], name)
		if i < 0 {
			return false
		}
		i += start
		if fits(text[:i], text[i+len(name):]) {
			return true
		}
		start = i + 1
	}
}

// contains reports whether name occurs in text and is not part of a longer
// name: "acme/widgets" is in "github.com/acme/widgets/pull/3" but not in
// "acme/widgets-internal". A dot or a slash may touch the name, so the box
// "staging" is in "staging.example.com".
func contains(text, name string, fold bool) bool {
	return find(text, name, fold, func(before, after string) bool {
		return !endsInName(before) && !startsWithName(after)
	})
}

// containsRepository is contains for an owner/name pair. A repository name
// can hold dots, so "acme/widgets.old" does not contain "acme/widgets"; a
// trailing ".git" does.
func containsRepository(text, repository string) bool {
	return find(text, repository, true, func(before, after string) bool {
		if rest, ok := strings.CutPrefix(after, ".git"); ok {
			after = rest
		}
		return !endsInName(before) && !continuesName(after)
	})
}

// continuesName reports whether after starts with a name character, or with
// a dot followed by one.
func continuesName(after string) bool {
	return startsWithName(after) || strings.HasPrefix(after, ".") && startsWithName(after[1:])
}

// containsWord reports whether name occurs in text on its own: not part of a
// longer name, a path or a dotted name. "acme" is on its own in "the acme
// org" but not in "acme/widgets" or "acme.dev"; the tag "v1.2" is not in
// "v1.2.3" and the branch "feat" is not in "feat/hmac".
func containsWord(text, name string, fold bool) bool {
	return find(text, name, fold, func(before, after string) bool {
		if endsInName(before) || strings.HasSuffix(before, ".") || strings.HasSuffix(before, "/") {
			return false
		}
		return !continuesName(after) && !strings.HasPrefix(after, "/")
	})
}

// containsRef reports whether text contains the branch or tag name on its
// own, bare or behind one of the ref prefixes.
func containsRef(text, name string, prefixes []string) bool {
	return containsWord(text, name, false) || slices.ContainsFunc(prefixes, func(p string) bool { return containsWord(text, p+name, false) })
}

// underNamedPrefix reports whether the task text names a branch prefix that
// contains branch, written as "feat/" or "feat/*".
func underNamedPrefix(text, branch string) bool {
	for i := 0; i < len(text); i++ {
		if i > 0 && (isNameByte(text[i-1]) || text[i-1] == '/' || text[i-1] == '.') {
			continue
		}
		// Collect the end of every "segment/" run starting at i.
		var ends []int
		for j := i; ; {
			k := j
			for k < len(text) && (isNameByte(text[k]) || text[k] == '.') {
				k++
			}
			if k == j || k == len(text) || text[k] != '/' {
				break
			}
			j = k + 1
			ends = append(ends, j)
		}
		// The longest run that is not followed by more of a name is the prefix.
		for n := len(ends) - 1; n >= 0; n-- {
			if end := ends[n]; end == len(text) || !isNameByte(text[end]) {
				if strings.HasPrefix(branch, text[i:end]) {
					return true
				}
				break
			}
		}
	}
	return false
}

// subject names what a request acts on, one field per kind of thing.
type subject struct {
	repository    string
	githubProject string // owner/number
	host          string
	account       string
	zone          string
	allZones      bool // a Cloudflare scope on the account instead of one zone
	project       string
	label         string // key=value, when a Hetzner request is limited to labelled resources
	dnsZone       string // a zone in a Hetzner project
	record        string
	role          string
	secret        string
	destination   string
	other         string // a target of a kind Baxter has no name for
}

// subjectOf reads the subject from the permission and its canonical target
// (grantval.Target.String, with the repository alone for a branch or a tag
// and the role alone for AWS).
func subjectOf(r RequestInfo) subject {
	perm, target := r.Permission, r.Target
	if !sshpolicy.IsSignPermission(perm) {
		if box, account, _, err := sshpolicy.ParsePermission(perm, nil); err == nil && strings.HasPrefix(perm, sshPermissionPrefix) {
			return subject{host: box, account: account}
		}
	}
	if target == "" {
		return subject{}
	}
	switch {
	case githubpolicy.IsProjectPermission(perm):
		return subject{githubProject: target}
	case githubpolicy.IsPermission(perm):
		return subject{repository: target}
	case cloudflare.IsPermission(perm):
		if target == cloudflare.AccountTarget {
			return subject{allZones: true}
		}
		return subject{zone: target}
	case perm == hetznerpolicy.PermHCloudDNS:
		project, rest, _ := strings.Cut(target, "/")
		zone, record, _ := strings.Cut(rest, "/")
		return subject{project: project, dnsZone: zone, record: record}
	case hetznerpolicy.IsPermission(perm):
		project, label, _ := strings.Cut(target, "[")
		return subject{project: project, label: strings.TrimSuffix(label, "]")}
	case perm == aws.Permission:
		return subject{role: target}
	case perm == secretpolicy.PermTokenUse, perm == secretpolicy.PermTokenRaw:
		name, destination, _ := strings.Cut(target, "@")
		return subject{secret: name, destination: destination}
	}
	return subject{other: target}
}

// storedByAgent reports whether r asks for a secret an agent stored. Its
// description was written by that agent, not by the operator.
func storedByAgent(r RequestInfo) bool {
	return r.Permission == secretpolicy.PermTokenRedeem || r.Permission == secretpolicy.PermTokenDelete
}

// isOwnerAndName reports whether s has the shape owner/name of one concrete
// repository.
func isOwnerAndName(s string) bool {
	owner, name, ok := strings.Cut(s, "/")
	return ok && owner != "" && name != "" && !strings.Contains(name, "/") &&
		!strings.ContainsFunc(s, func(r rune) bool { return r == '@' || r == '*' || unicode.IsSpace(r) })
}

// checkLine returns the facts about in, as one line of sentences, or "" when
// no check has anything to say. Every fact is a reason for doubt: an empty
// line means each name in the request is in the task text and cannot be
// confused with another configured name.
//
// refuse is set for the one case the checks settle themselves: the request
// names a thing by a name two systems share, and the task text mentions only
// the other system.
func checkLine(in Input) (line string, refuse bool) {
	text, r, known := in.Intent, in.Request, in.Known
	s := subjectOf(r)
	var facts []string
	add := func(fact string) {
		if !slices.Contains(facts, fact) {
			facts = append(facts, fact)
		}
	}

	// Names of things the task has to name: say so when it does not.
	if isOwnerAndName(s.repository) && !containsRepository(text, s.repository) {
		owner, name, _ := strings.Cut(s.repository, "/")
		switch {
		case !containsWord(text, owner, true):
			add(factNoRepository)
		case containsWord(text, name, true):
			add(factOwnerAndShortName)
		default:
			add(factOwnerOnly)
		}
	}
	if s.githubProject != "" && !containsWord(text, s.githubProject, true) {
		add(factNoGitHubProject)
	}
	var workflow Workflow
	if len(r.Workflow) > 0 && json.Unmarshal(r.Workflow, &workflow) == nil {
		if workflow.ID != "" && !contains(text, workflow.ID, false) {
			add(factNoWorkflowID)
		}
		if workflow.Ref != "" && !containsRef(text, workflow.Ref, branchPrefixes) && !containsRef(text, workflow.Ref, tagPrefixes) {
			add(factNoWorkflowRef)
		}
	}
	if s.host != "" && !contains(text, s.host, true) {
		add(factNoHost)
	}
	if s.project != "" && !contains(text, s.project, true) {
		add(factNoProject)
	}
	for _, zone := range []string{s.zone, s.dnsZone} {
		if zone != "" && !contains(text, zone, true) {
			add(factNoZone)
		}
	}
	if rest, ok := strings.CutPrefix(r.AWSResource, s3Prefix); ok {
		bucket, object, _ := strings.Cut(rest, "/")
		if bucket != "" && !contains(text, bucket, true) {
			add(factNoBucket)
		}
		if object != "" && !contains(text, object, false) && !contains(text, object[strings.LastIndexByte(object, '/')+1:], false) {
			add(factNoObject)
		}
	}
	// A branch or a tag has to be there on its own: "v1.2" is not named by
	// "v1.2.3", nor "feat" by "feat/hmac". A pattern has to be written out.
	// Branches under the agent's own prefix need no naming.
	own := r.AgentID != "" && strings.HasPrefix(r.Branch, "agent/"+r.AgentID+"/")
	switch {
	case r.Tag == "":
	case strings.Contains(r.Tag, "*"):
		if r.Tag == "*" || !containsRef(text, r.Tag, tagPrefixes) {
			add(factNoTagPattern)
		}
	case !containsRef(text, r.Tag, tagPrefixes):
		add(factNoTag)
	}
	switch {
	case r.Branch == "" || own:
	case strings.Contains(r.Branch, "*"):
		if r.Branch == "*" || !containsRef(text, r.Branch, branchPrefixes) {
			add(factNoBranchPattern)
		}
	case !containsRef(text, r.Branch, branchPrefixes) && !underNamedPrefix(text, r.Branch):
		add(factNoBranch)
	}
	if n := len(workflow.Inputs); n > 0 {
		missing := 0
		for name := range workflow.Inputs {
			if !contains(text, name, false) {
				missing++
			}
		}
		if missing > 0 {
			verb := "are"
			if missing == 1 {
				verb = "is"
			}
			add(fmt.Sprintf("%d of the %d workflow input names %s not in the task text.", missing, n, verb))
		}
	}

	// Names the operator defines. An agent may not know them, so the fact
	// says what there is to go by instead: whether the task names a
	// different configured one, and whether the operator described this one.
	type definedName struct {
		noun, name string
		configured []string
	}
	defined := []definedName{
		{nounAccount, s.account, known.Accounts},
		{nounRole, s.role, known.Roles},
		{nounSecret, s.secret, known.Secrets},
	}
	siblings := func(d definedName) string {
		var others []string
		for _, n := range d.configured {
			if n != d.name && containsWord(text, n, false) {
				others = append(others, strconv.Quote(n))
			}
		}
		slices.Sort(others)
		return strings.Join(slices.Compact(others), ", ")
	}
	plural := func(list string) (string, string) {
		if strings.Contains(list, ", ") {
			return "s", "are"
		}
		return "", "is"
	}
	for _, d := range defined {
		if d.name == "" || contains(text, d.name, false) {
			continue
		}
		fact := "The task text does not contain the name of this " + d.noun + "."
		if others := siblings(d); others != "" {
			ending, verb := plural(others)
			fact += fmt.Sprintf(" It contains the word%s %s, which %s also the name of a different configured %s.", ending, others, verb, d.noun)
		}
		switch {
		case d.noun == nounAccount:
			accounts := slices.Clone(d.configured)
			slices.Sort(accounts)
			fact += " Configured login accounts on this host: " + strings.Join(accounts, ", ") + "."
		case r.Description == "":
			fact += " The operator has not described it."
		default:
			fact += " The description shown is the operator's."
		}
		add(fact)
	}

	// One name configured as two different things. The task text settles
	// which one is meant when it mentions only one of the two systems.
	shared := func(mine, theirs []string, unclear, other string) {
		switch a, b := mentions(text, mine), mentions(text, theirs); {
		case a && !b:
		case b && !a:
			add(other)
			refuse = true
		default:
			add(unclear)
		}
	}
	if s.host != "" && slices.Contains(known.Projects, s.host) {
		shared(sshWords, hetznerWords, factHostIsAlsoProject, factTaskIsAboutHetzner)
	}
	if s.project != "" && slices.Contains(known.Hosts, s.project) {
		shared(hetznerWords, sshWords, factProjectIsAlsoHost, factTaskIsAboutSSH)
	}
	for _, d := range defined {
		if d.name == "" || !contains(text, d.name, false) {
			continue
		}
		if others := siblings(d); others != "" {
			ending, verb := plural(others)
			add(fmt.Sprintf("The task text contains the name of this %s and also the word%s %s, which %s the name of a different configured %s.", d.noun, ending, others, verb, d.noun))
		}
	}

	return strings.Join(facts, " "), refuse
}
