package githubpolicy

import (
	"errors"
	"fmt"
	"strings"

	"github.com/rot256/agent-oidc-gateway/internal/grants/grantval"
)

// Repository visibilities, as GitHub names them in its REST API.
const (
	VisibilityPublic   = "public"
	VisibilityPrivate  = "private"
	VisibilityInternal = "internal"
)

// Options of a github:repos:create request target.
const (
	createOptionTemplate = "template"
	createOptionInit     = "init"
)

// ValidRepoName reports whether name is a repository name GitHub keeps as
// given: ASCII letters, digits, '.', '-' and '_', at most 100 bytes, not "."
// or "..", and not ending in ".git". GitHub rewrites other names (a space
// becomes '-'), so a create request for one would make a repository other
// than the one named.
func ValidRepoName(name string) bool {
	return reRepo.MatchString(name) && name != "." && name != ".." && !strings.HasSuffix(strings.ToLower(name), ".git")
}

// CreateOptionReason classifies why a github:repos:create option failed
// validation.
type CreateOptionReason string

const (
	CreateOptionDuplicate CreateOptionReason = "duplicate"
	CreateOptionUnknown   CreateOptionReason = "unknown"
	CreateOptionConflict  CreateOptionReason = "conflict"
	CreateOptionTemplate  CreateOptionReason = "invalid_template"
)

// ErrInvalidCreateOption is unwrapped by all *CreateOptionError failures.
var ErrInvalidCreateOption = errors.New("invalid repos:create option")

// CreateOptionError reports an invalid option on a github:repos:create
// target or credential group rule.
type CreateOptionError struct {
	Reason CreateOptionReason
	Option string
}

func (e *CreateOptionError) Error() string {
	switch e.Reason {
	case CreateOptionDuplicate:
		return fmt.Sprintf("duplicate %q option", e.Option)
	case CreateOptionConflict:
		return fmt.Sprintf("option %q conflicts with an earlier option", e.Option)
	case CreateOptionTemplate:
		return fmt.Sprintf("invalid template repository in %q: expected template=owner/name", e.Option)
	default:
		return fmt.Sprintf("unknown repos:create option %q", e.Option)
	}
}

func (e *CreateOptionError) Unwrap() error {
	return ErrInvalidCreateOption
}

func isVisibility(s string) bool {
	return s == VisibilityPublic || s == VisibilityPrivate || s == VisibilityInternal
}

// ParseRepoCreateTarget parses a github:repos:create request target
// `owner/name[ public|private|internal][ template=owner/name][ init]`: the
// repository to create, its visibility (private when omitted), the template
// repository it is generated from, and whether GitHub adds an initial
// commit (a README, license or .gitignore it generates). A template and init
// exclude each other, as they do on GitHub. Owner, name and template are
// lowercased: GitHub names are case-insensitive.
func ParseRepoCreateTarget(raw string) (grantval.Target, error) {
	targetPart, opts, err := splitTargetAndOptions(raw)
	if err != nil {
		return grantval.Target{}, err
	}
	repo, err := ParseRepoTarget(targetPart)
	if err != nil {
		return grantval.Target{}, err
	}
	target := grantval.Target{Kind: grantval.TargetRepoCreate, Owner: repo.Owner, Repo: repo.Repo}
	for _, opt := range opts {
		switch {
		case isVisibility(opt):
			if target.Visibility != "" {
				return grantval.Target{}, &CreateOptionError{Reason: CreateOptionDuplicate, Option: opt}
			}
			target.Visibility = opt
		case opt == createOptionInit:
			if target.Init {
				return grantval.Target{}, &CreateOptionError{Reason: CreateOptionDuplicate, Option: opt}
			}
			if target.Template != "" {
				return grantval.Target{}, &CreateOptionError{Reason: CreateOptionConflict, Option: opt}
			}
			target.Init = true
		case strings.HasPrefix(opt, createOptionTemplate+"="):
			if target.Template != "" {
				return grantval.Target{}, &CreateOptionError{Reason: CreateOptionDuplicate, Option: createOptionTemplate}
			}
			if target.Init {
				return grantval.Target{}, &CreateOptionError{Reason: CreateOptionConflict, Option: opt}
			}
			tmpl, err := ParseRepoTarget(strings.TrimPrefix(opt, createOptionTemplate+"="))
			if err != nil {
				return grantval.Target{}, &CreateOptionError{Reason: CreateOptionTemplate, Option: opt}
			}
			target.Template = tmpl.Owner + "/" + tmpl.Repo
		default:
			return grantval.Target{}, &CreateOptionError{Reason: CreateOptionUnknown, Option: opt}
		}
	}
	if target.Visibility == "" {
		target.Visibility = VisibilityPrivate
	}
	return target, nil
}

// Options of a github:repos:create credential group rule: each allows
// requests that private, template-free creation does not cover.
const (
	createRuleAllowPublic   = VisibilityPublic
	createRuleAllowInternal = VisibilityInternal
	createRuleAllowTemplate = createOptionTemplate
)

// parseCreateRule parses the target and options of a
// `github:repos:create [* | OWNER | OWNER/<name-pattern>] [public] [internal] [template]`
// credential group rule. The name pattern is an exact repository name or a
// prefix with one trailing '*', and may use {agent}. Without options a rule
// covers private repositories created without a template.
func parseCreateRule(target string, opts []string) (string, RepoRule, error) {
	if strings.Contains(target, "@") {
		return "", RepoRule{}, &RuleError{Reason: RuleReasonRefUnsupported, Value: PermReposCreate}
	}
	rr := RepoRule{CreateOwner: "*", CreateName: "*"}
	if target != "" && target != "*" {
		if len(target) > grantval.MaxTargetLength || grantval.ContainsDisallowedRune(target) {
			return "", RepoRule{}, &RuleError{Reason: RuleReasonInvalidRepoPattern, Value: target}
		}
		owner, name, hasName := strings.Cut(target, "/")
		if owner != "*" && !ValidOwner(owner) {
			return "", RepoRule{}, &RuleError{Reason: RuleReasonInvalidOwnerPattern, Value: owner}
		}
		if strings.ContainsAny(owner, "{}") {
			return "", RepoRule{}, &RuleError{Reason: RuleReasonPlaceholderDisallowed}
		}
		rr.CreateOwner = strings.ToLower(owner)
		if hasName {
			if err := validateCreateNamePattern(name); err != nil {
				return "", RepoRule{}, err
			}
			rr.CreateName = strings.ToLower(name)
		}
	}
	for _, opt := range opts {
		var flag *bool
		switch opt {
		case createRuleAllowPublic:
			flag = &rr.AllowPublic
		case createRuleAllowInternal:
			flag = &rr.AllowInternal
		case createRuleAllowTemplate:
			flag = &rr.AllowTemplate
		default:
			return "", RepoRule{}, &CreateOptionError{Reason: CreateOptionUnknown, Option: opt}
		}
		if *flag {
			return "", RepoRule{}, &CreateOptionError{Reason: CreateOptionDuplicate, Option: opt}
		}
		*flag = true
	}
	rr.IsCreate = true
	return rr.createRuleTarget(), rr, nil
}

// validateCreateNamePattern checks a repository name pattern: "*", an exact
// name, or a prefix ending in one '*'. {agent} stands for a valid name part.
func validateCreateNamePattern(pattern string) error {
	expanded := strings.ReplaceAll(pattern, AgentPlaceholder, "agent")
	if strings.ContainsAny(expanded, "{}") {
		return &RuleError{Reason: RuleReasonInvalidNamePattern, Value: pattern}
	}
	if expanded == "*" {
		return nil
	}
	prefix, wild := strings.CutSuffix(expanded, "*")
	if strings.Contains(prefix, "*") {
		return &RuleError{Reason: RuleReasonInvalidNamePattern, Value: pattern}
	}
	candidate := prefix
	if wild {
		candidate += "x"
	}
	if !ValidRepoName(candidate) {
		return &RuleError{Reason: RuleReasonInvalidNamePattern, Value: pattern}
	}
	return nil
}

func (r RepoRule) createRuleTarget() string {
	parts := []string{r.CreateOwner + "/" + r.CreateName}
	if r.CreateOwner == "*" && r.CreateName == "*" {
		parts[0] = "*"
	}
	if r.AllowPublic {
		parts = append(parts, createRuleAllowPublic)
	}
	if r.AllowInternal {
		parts = append(parts, createRuleAllowInternal)
	}
	if r.AllowTemplate {
		parts = append(parts, createRuleAllowTemplate)
	}
	return strings.Join(parts, " ")
}

// matchesCreate reports whether the github:repos:create rule r covers pair
// for agentName.
func (r RepoRule) matchesCreate(rulePerm, agentName string, pair grantval.Pair) bool {
	if rulePerm != PermReposCreate || pair.Permission != PermReposCreate || !r.IsCreate ||
		pair.Target.Kind != grantval.TargetRepoCreate || pair.Target.Owner == "" || pair.Target.Repo == "" {
		return false
	}
	if r.CreateOwner != "*" && r.CreateOwner != strings.ToLower(pair.Target.Owner) {
		return false
	}
	name, ok := ExpandAgentPattern(r.CreateName, agentName)
	if !ok || !MatchRefPattern(strings.ToLower(name), strings.ToLower(pair.Target.Repo)) {
		return false
	}
	switch pair.Target.Visibility {
	case VisibilityPrivate:
	case VisibilityPublic:
		if !r.AllowPublic {
			return false
		}
	case VisibilityInternal:
		if !r.AllowInternal {
			return false
		}
	default:
		return false
	}
	return pair.Target.Template == "" || r.AllowTemplate
}
