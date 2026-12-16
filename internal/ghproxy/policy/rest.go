package policy

import (
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	api "github.com/rot256/agent-oidc-gateway/internal/github/githubapi"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/grants/grantval"
)

const maxRESTPage = 10

var fullCommitSHA = regexp.MustCompile(`^[a-fA-F0-9]{40}$`)

var workflowFilename = regexp.MustCompile(`^[a-zA-Z0-9_-][a-zA-Z0-9_.-]*[.]ya?ml$`)

var pathEscapeSequence = regexp.MustCompile(`%[0-9A-Fa-f]{2}`)

// REST binds a response projection to a validated repository-relative route.
// Suffix holds decoded path components. The dispatcher prepends the repository's
// authorized numeric ID and escapes each component when building the request.
type REST struct {
	Read
	Suffix []string
	Query  url.Values
	ID     int64
	page   int
}

func PlanREST(method, escapedPath, rawQuery string) (REST, error) {
	rest, ok := strings.CutPrefix(escapedPath, "/repos/")
	if method != http.MethodGet || !ok {
		return REST{}, ErrUnmapped
	}
	names := strings.Split(rest, "/")
	if len(names) < 2 {
		return REST{}, ErrUnmapped
	}
	plan := REST{Suffix: names[2:]}
	permission := githubpolicy.PermContentsRead
	switch {
	case len(plan.Suffix) == 0:
		plan.Operation = RepositoryView
	case restPath(plan.Suffix, "readme"):
		plan.Operation = RepositoryREADME
	case restPath(plan.Suffix, "releases", "latest"):
		plan.Operation = ReleaseView
	case restPath(plan.Suffix, "releases", ":id"):
		plan.Operation = ReleaseView
		plan.ID, _ = strconv.ParseInt(plan.Suffix[1], 10, 64)
	case len(plan.Suffix) == 3 && restPath(plan.Suffix[:2], "releases", "tags"):
		// A release tag is the only route component that may be escaped.
		// Reject an escape that would acquire meaning on a second decode.
		escapedTag := plan.Suffix[2]
		tag, err := url.PathUnescape(escapedTag)
		if err != nil || len(tag) > 256 || githubpolicy.ValidateUTF8TagName(tag) != nil ||
			url.PathEscape(tag) != escapedTag || pathEscapeSequence.MatchString(tag) {
			return REST{}, ErrUnmapped
		}
		plan.Suffix[2] = tag
		plan.Operation = ReleaseView
	default:
		permission = githubpolicy.PermActionsRead
		if !plan.registerActions() {
			return REST{}, ErrUnmapped
		}
	}
	target, err := githubpolicy.ParseRepoTarget(names[0] + "/" + names[1])
	if err != nil {
		return REST{}, ErrInvalid
	}
	plan.Grant = grantval.Pair{Permission: permission, Target: target}
	if err := plan.setQuery(rawQuery); err != nil {
		return REST{}, err
	}
	return plan, nil
}

func (p *REST) registerActions() bool {
	switch {
	case restPath(p.Suffix, "check-runs", ":id", "annotations"):
		p.Operation = RunAnnotations
		p.ID, _ = strconv.ParseInt(p.Suffix[1], 10, 64)
		return true
	case restPath(p.Suffix, "actions", "jobs", ":id"):
		p.Operation = RunJob
	case restPath(p.Suffix, "actions", "runs"):
		p.Operation = RunList
	case restPath(p.Suffix, "actions", "runs", ":id"):
		p.Operation = RunView
	case restPath(p.Suffix, "actions", "runs", ":id", "jobs"):
		p.Operation = RunJobs
	case restPath(p.Suffix, "actions", "runs", ":id", "artifacts"):
		p.Operation = RunArtifacts
	case restPath(p.Suffix, "actions", "workflows", ":id", "runs"):
		p.Operation = RunList
	case restPath(p.Suffix, "actions", "workflows", ":id"), len(p.Suffix) == 3 && restPath(p.Suffix[:2], "actions", "workflows") && len(p.Suffix[2]) <= 255 && workflowFilename.MatchString(p.Suffix[2]):
		p.Operation = WorkflowView
	case restPath(p.Suffix, "actions", "workflows"):
		p.Operation = WorkflowList
	default:
		return false
	}
	if len(p.Suffix) > 2 {
		p.ID, _ = strconv.ParseInt(p.Suffix[2], 10, 64)
	}
	return true
}

func restPath(path []string, pattern ...string) bool {
	if len(path) != len(pattern) {
		return false
	}
	for i, part := range pattern {
		switch part {
		case ":id":
			id, err := strconv.ParseInt(path[i], 10, 64)
			if err != nil || id <= 0 || strconv.FormatInt(id, 10) != path[i] {
				return false
			}
		default:
			if path[i] != part {
				return false
			}
		}
	}
	return true
}

func (p *REST) setQuery(raw string) error {
	if len(raw) > 2048 {
		return ErrInvalid
	}
	values, err := url.ParseQuery(raw)
	if err != nil {
		return ErrInvalid
	}
	for key, entries := range values {
		if len(entries) != 1 || entries[0] == "" {
			return ErrInvalid
		}
		switch key {
		case "ref":
			if p.Operation != RepositoryREADME {
				return ErrUnmapped
			}
			if githubpolicy.ValidateUTF8BranchName(entries[0]) != nil {
				return ErrInvalid
			}
		case "per_page", "page":
			if !p.paged() {
				return ErrUnmapped
			}
		case "exclude_pull_requests":
			if (p.Operation != RunList && p.Operation != RunView) || entries[0] != "true" {
				return ErrUnmapped
			}
		case "branch", "head_sha":
			if p.Operation != RunList {
				return ErrUnmapped
			}
			if key == "branch" && githubpolicy.ValidateUTF8BranchName(entries[0]) != nil || key == "head_sha" && !fullCommitSHA.MatchString(entries[0]) {
				return ErrInvalid
			}
		case "event", "status", "actor", "created":
			if p.Operation != RunList {
				return ErrUnmapped
			}
		default:
			return ErrUnmapped
		}
	}
	page, perPage := 1, 30
	for key, bound := range map[string]int{"page": maxRESTPage, "per_page": 100} {
		if value := values.Get(key); value != "" {
			number, err := strconv.Atoi(value)
			if err != nil || number <= 0 || number > bound || strconv.Itoa(number) != value {
				return ErrInvalid
			}
			if key == "page" {
				page = number
			} else {
				perPage = number
			}
		}
	}
	if p.Operation == RunList && githubpolicy.ValidateCIRunsFilters(api.CIRunsInput{
		Repo: p.Grant.Target.String(), Limit: perPage, Event: values.Get("event"),
		Status: values.Get("status"), Actor: values.Get("actor"), Created: values.Get("created"),
	}) != nil {
		return ErrInvalid
	}
	if p.Operation == RunList || p.Operation == RunView {
		values.Set("exclude_pull_requests", "true")
	}
	p.Query, p.page = values, page
	return nil
}

// NextQuery rebuilds the next-page query from an admitted request, retaining
// all of its filters. At the page cap it returns an empty query so the
// current page can be delivered without a next link.
func (p REST) NextQuery() (string, error) {
	if !p.paged() {
		return "", ErrUpstreamResponse
	}
	if p.page >= maxRESTPage {
		return "", nil
	}
	values := make(url.Values, len(p.Query)+1)
	for key, entries := range p.Query {
		values[key] = entries
	}
	values.Set("page", strconv.Itoa(p.page+1))
	return values.Encode(), nil
}

func (p REST) paged() bool {
	switch p.Operation {
	case RunList, RunJobs, RunAnnotations, RunArtifacts, WorkflowList:
		return true
	default:
		return false
	}
}
