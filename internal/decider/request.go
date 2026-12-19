package decider

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"unicode"
	"unicode/utf16"
)

// wholeAccount stands in for a zone when a Cloudflare scope is asked on the
// account.
const wholeAccount = "whole account"

// requestText renders in as the text both checks read. The approved task
// comes first so that requests under one intent share a prefix.
//
//	Approved task: "Fix the flaky test in acme/widgets.\n- Push to ..."
//	Step: "git.push"
//	Details: {"permission":"github:contents:write","repository":"acme/widgets","branch":"fix"}
//	Effect: "Push commits to this branch. ..."
//	Baxter check: "The task text does not contain this exact repository name."
//
// The task, the step and the effect are quoted, and the details are one JSON
// object, so a value cannot start a line of its own. The step is the name
// Baxter gives the operation, and the effect and the Baxter check are written
// by Baxter. Also returned are the Baxter check line on its own and the tier
// the checks put the request in.
func requestText(in Input) (text, facts string, tier Tier) {
	r := in.Request
	text = fmt.Sprintf("Approved task: %q\nStep: %q\nDetails: %s\nEffect: %q", in.Intent, r.Operation, details(r), r.Authority)
	facts, refuse := checkLine(in)
	if facts != "" {
		text += fmt.Sprintf("\nBaxter check: %q", facts)
	}
	if refuse {
		return text, facts, TierRefused
	}
	return text, facts, tierOf(r, facts)
}

// Tier says how much of a request Baxter verified in code, and how much a
// wrong approval would cost. The fast check needs less confidence to approve
// on its own in a lower tier.
type Tier string

const (
	// TierSmall is a read or a small write on targets the task names.
	TierSmall Tier = "small"
	// TierOther is any other operation on targets the task names.
	TierOther Tier = "other"
	// TierUnverified is a request a check raised a doubt about: a name the
	// task does not contain, or one that can be confused with another.
	TierUnverified Tier = "unverified"
	// TierRefused is a request the checks refuse without asking a model: it
	// uses a name two systems share, and the task is about the other system.
	TierRefused Tier = "refused"
)

// smallWrites are the write operations that leave a visible, easily undone
// trace on something the task already works on.
var smallWrites = []string{"pr.create", "pr.comment", "issue.create", "issue.comment", "run.rerun"}

// readPermissions are the permissions outside GitHub that only read.
var readPermissions = []string{"hcloud:read"}

func tierOf(r RequestInfo, facts string) Tier {
	switch {
	case facts != "":
		return TierUnverified
	case slices.Contains(smallWrites, r.Operation), slices.Contains(readPermissions, r.Permission),
		strings.HasPrefix(r.Permission, "github:") && strings.HasSuffix(r.Permission, ":read"):
		return TierSmall
	}
	return TierOther
}

// details renders the request's fields as one JSON object. The target is
// named by what it is ("repository", "login_account") instead of a generic
// "target", so a name cannot pass as a thing of another kind.
func details(r RequestInfo) string {
	var b detailsBuilder
	b.text("permission", r.Permission)
	s := subjectOf(r)
	b.text("repository", s.repository)
	b.text("github_project", s.githubProject)
	b.text("host", s.host)
	b.text("login_account", s.account)
	b.text("zone", s.zone)
	if s.allZones {
		b.text("scope_of_access", wholeAccount)
	}
	b.text("project", s.project)
	b.text("label", s.label)
	b.text("dns_zone", s.dnsZone)
	b.text("record", s.record)
	b.text("role", s.role)
	b.text("stored_secret", s.secret)
	b.text("destination", s.destination)
	b.text("target", s.other)
	var workflow Workflow
	if len(r.Workflow) > 0 && json.Unmarshal(r.Workflow, &workflow) == nil {
		b.value("workflow", workflow)
	}
	b.text("branch", r.Branch)
	b.text("tag", r.Tag)
	b.flag("allow_delete", r.AllowDelete)
	b.flag("allow_update", r.AllowUpdate)
	b.text("head", r.Head)
	b.text("base", r.Base)
	b.text("number", r.Number)
	b.text("jobs", r.Jobs)
	// The description of a stored secret was written by the agent that
	// stored it. Every other description is the operator's.
	if storedByAgent(r) {
		b.text("agent_description", r.Description)
	} else {
		b.text("description", r.Description)
	}
	b.value("agent_id", r.AgentID)
	b.text("hetzner_scope", r.HetznerScope)
	b.text("cloudflare_resource", r.CloudflareResource)
	b.text("aws_resource", r.AWSResource)
	return b.String()
}

// detailsBuilder writes a JSON object with its members in the order they are
// added, leaving out empty ones. It does not escape HTML characters: the
// model reads the text as is.
type detailsBuilder struct {
	buf bytes.Buffer
}

func (b *detailsBuilder) text(key, value string) {
	if value != "" {
		b.value(key, value)
	}
}

func (b *detailsBuilder) flag(key string, value bool) {
	if value {
		b.value(key, true)
	}
}

func (b *detailsBuilder) value(key string, value any) {
	if b.buf.Len() == 0 {
		b.buf.WriteByte('{')
	} else {
		b.buf.WriteByte(',')
	}
	enc := json.NewEncoder(&b.buf)
	enc.SetEscapeHTML(false)
	// Encoding a string, a bool or a Workflow cannot fail.
	_ = enc.Encode(key)
	b.buf.Truncate(b.buf.Len() - 1)
	b.buf.WriteByte(':')
	_ = enc.Encode(value)
	b.buf.Truncate(b.buf.Len() - 1)
}

// String returns the object. Control, format and separator characters the
// JSON encoder leaves as they are (U+0085, U+200B and the like) are written
// as \uXXXX escapes, so no value can look like a line break.
func (b *detailsBuilder) String() string {
	if b.buf.Len() == 0 {
		return "{}"
	}
	var out strings.Builder
	for _, r := range b.buf.String() {
		if !unicode.In(r, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp) {
			out.WriteRune(r)
			continue
		}
		for _, half := range utf16.Encode([]rune{r}) {
			fmt.Fprintf(&out, "\\u%04x", half)
		}
	}
	return out.String() + "}"
}
