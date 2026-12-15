package github

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	api "github.com/rot256/agent-oidc-gateway/internal/github/githubapi"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/strictjson"
)

// GitHub Projects (v2). Bxtion reads and writes projects with fixed
// GraphQL selections that carry what gh 2.107.0 reads, resolving whether the
// owner is a user or an organization as gh does.
//
// Cross-repository safety: a project can hold issues and pull requests from
// any repository Bxtion's token sees. An item whose content is in a
// repository the identity may not read (github:issues:read for an issue,
// github:pull-requests:read for a pull request) is redacted: its content is
// left out, as GitHub leaves out content its viewer may not see (gh shows
// such an item with an empty type, title, number and repository), together
// with every field value derived from the content (title, labels, milestone,
// repository, assignees, reviewers, linked pull requests). The project's own
// field values (status, text, number, date, iteration) stay. Adding an issue
// or pull request to a project needs read on its repository.

var (
	// errProjectsNoneReadable: the owner has projects, but the identity may
	// read none of them.
	errProjectsNoneReadable = errors.New("github: no readable project")
	// errProjectNoCoverage: the identity holds no grant or standing rule
	// that could cover a project of the owner, so Bxtion does not list
	// the owner's projects.
	errProjectNoCoverage = errors.New("github: no project grant for owner")
	// errProjectOwnerUnknown: GitHub resolved the login to both a user and
	// an organization, or to neither type gh knows.
	errProjectOwnerUnknown = errors.New("github: unknown project owner type")
	// The not-found outcomes gh words in its own way: a login that is
	// neither a user nor an organization, an issue or pull request URL that
	// does not resolve to one, and node IDs (an item, a draft issue, a
	// project) that do not resolve.
	errProjectOwnerMissing    = errors.New("github: project owner not found")
	errProjectResourceMissing = errors.New("github: issue or pull request not found")
	errProjectItemMissing     = errors.New("github: project item not found")
	errProjectDraftMissing    = errors.New("github: draft issue not found")
	errProjectIDMissing       = errors.New("github: project ID not found")
)

const (
	projectOwnerUser = "User"
	projectOwnerOrg  = "Organization"

	// maxProjectFieldValues is the number of field values read per item, as
	// gh reads them (fieldValues(first: 100)).
	maxProjectFieldValues = 100
)

const (
	projectFieldSelection = `__typename ... on ProjectV2Field { id name dataType } ... on ProjectV2IterationField { id name dataType }
		... on ProjectV2SingleSelectField { id name dataType options { id name } }`
	projectBaseSelection = `number url shortDescription public closed title id readme
		owner { __typename ... on User { login } ... on Organization { login } }
		itemCount: items(first: 0) { totalCount } fieldCount: fields(first: 0) { totalCount }`
	projectItemSelection = `id content { __typename ... on DraftIssue { id title body }
		... on Issue { title body number url repository { nameWithOwner } }
		... on PullRequest { title body number url repository { nameWithOwner } } }
		fieldValues(first: 100) { nodes { __typename
		... on ProjectV2ItemFieldDateValue { date field { ` + projectFieldSelection + ` } }
		... on ProjectV2ItemFieldIterationValue { title startDate duration iterationId field { ` + projectFieldSelection + ` } }
		... on ProjectV2ItemFieldLabelValue { labels(first: 10) { nodes { name } } field { ` + projectFieldSelection + ` } }
		... on ProjectV2ItemFieldNumberValue { number field { ` + projectFieldSelection + ` } }
		... on ProjectV2ItemFieldSingleSelectValue { name field { ` + projectFieldSelection + ` } }
		... on ProjectV2ItemFieldTextValue { text field { ` + projectFieldSelection + ` } }
		... on ProjectV2ItemFieldMilestoneValue { milestone { title description dueOn } field { ` + projectFieldSelection + ` } }
		... on ProjectV2ItemFieldPullRequestValue { pullRequests(first: 10) { nodes { url repository { nameWithOwner } } } field { ` + projectFieldSelection + ` } }
		... on ProjectV2ItemFieldRepositoryValue { repository { url } field { ` + projectFieldSelection + ` } }
		... on ProjectV2ItemFieldUserValue { users(first: 10) { nodes { login } } field { ` + projectFieldSelection + ` } }
		... on ProjectV2ItemFieldReviewerValue { reviewers(first: 10) { nodes { __typename ... on Team { name } ... on User { login } } }
			field { ` + projectFieldSelection + ` } } } }`
)

type gqlProjectOwner struct {
	TypeName string `json:"__typename"`
	Login    string `json:"login"`
}

type gqlCount struct {
	TotalCount *int `json:"totalCount"`
}

type gqlProjectField struct {
	TypeName string `json:"__typename"`
	ID       string `json:"id"`
	Name     string `json:"name"`
	DataType string `json:"dataType"`
	Options  []struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"options"`
}

type gqlNameNodes struct {
	Nodes []*struct {
		TypeName string `json:"__typename"`
		Name     string `json:"name"`
		Login    string `json:"login"`
		URL      string `json:"url"`
		// Repository is a linked pull request's.
		Repository *gqlRepoName `json:"repository"`
	} `json:"nodes"`
}

type gqlFieldValue struct {
	TypeName    string           `json:"__typename"`
	Field       *gqlProjectField `json:"field"`
	Date        string           `json:"date"`
	Text        string           `json:"text"`
	Name        string           `json:"name"`
	Number      float64          `json:"number"`
	Title       string           `json:"title"`
	StartDate   string           `json:"startDate"`
	Duration    int              `json:"duration"`
	IterationID string           `json:"iterationId"`
	Labels      *gqlNameNodes    `json:"labels"`
	Milestone   *struct {
		Title       string `json:"title"`
		Description string `json:"description"`
		DueOn       string `json:"dueOn"`
	} `json:"milestone"`
	PullRequests *gqlNameNodes `json:"pullRequests"`
	Repository   *struct {
		URL string `json:"url"`
	} `json:"repository"`
	Users     *gqlNameNodes `json:"users"`
	Reviewers *gqlNameNodes `json:"reviewers"`
}

type gqlRepoName struct {
	NameWithOwner string `json:"nameWithOwner"`
}

type gqlProjectItem struct {
	ID      string `json:"id"`
	Content *struct {
		TypeName   string       `json:"__typename"`
		ID         string       `json:"id"`
		Title      string       `json:"title"`
		Body       string       `json:"body"`
		Number     int          `json:"number"`
		URL        string       `json:"url"`
		Repository *gqlRepoName `json:"repository"`
	} `json:"content"`
	FieldValues *struct {
		Nodes []*gqlFieldValue `json:"nodes"`
	} `json:"fieldValues"`
}

type gqlProject struct {
	Number           int                               `json:"number"`
	URL              string                            `json:"url"`
	ShortDescription string                            `json:"shortDescription"`
	Public           bool                              `json:"public"`
	Closed           bool                              `json:"closed"`
	Title            string                            `json:"title"`
	ID               string                            `json:"id"`
	Readme           *string                           `json:"readme"`
	Owner            gqlProjectOwner                   `json:"owner"`
	ItemCount        gqlCount                          `json:"itemCount"`
	FieldCount       gqlCount                          `json:"fieldCount"`
	FieldPage        *graphConnection[gqlProjectField] `json:"fieldPage"`
	ItemPage         *graphConnection[gqlProjectItem]  `json:"itemPage"`
}

// project converts a ProjectV2 GitHub returned for owner and number,
// refusing an answer for another project.
func (p *gqlProject) project(owner string, number int) (api.Project, error) {
	if p == nil || p.Number != number || p.ID == "" || p.URL == "" ||
		!strings.EqualFold(p.Owner.Login, owner) ||
		(p.Owner.TypeName != projectOwnerUser && p.Owner.TypeName != projectOwnerOrg) ||
		p.ItemCount.TotalCount == nil || *p.ItemCount.TotalCount < 0 ||
		p.FieldCount.TotalCount == nil || *p.FieldCount.TotalCount < 0 {
		return api.Project{}, ErrUpstream
	}
	out := api.Project{
		Number: p.Number, URL: p.URL, ShortDescription: p.ShortDescription, Public: p.Public, Closed: p.Closed,
		Title: p.Title, ID: p.ID, OwnerType: p.Owner.TypeName, OwnerLogin: p.Owner.Login,
		ItemCount: *p.ItemCount.TotalCount, FieldCount: *p.FieldCount.TotalCount,
	}
	if p.Readme != nil {
		out.Readme = *p.Readme
	}
	return out, nil
}

func (f *gqlProjectField) field() (api.ProjectField, bool) {
	if f == nil || f.TypeName == "" {
		return api.ProjectField{}, false
	}
	out := api.ProjectField{Type: f.TypeName}
	switch f.TypeName {
	case "ProjectV2Field", "ProjectV2IterationField", "ProjectV2SingleSelectField":
		if f.ID == "" {
			return api.ProjectField{}, false
		}
		out.ID, out.Name, out.DataType = f.ID, f.Name, f.DataType
	}
	if f.TypeName == "ProjectV2SingleSelectField" {
		for _, o := range f.Options {
			out.Options = append(out.Options, api.ProjectFieldOption{ID: o.ID, Name: o.Name})
		}
	}
	return out, true
}

func names(nodes *gqlNameNodes, pick func(typeName, name, login, url string) string) []string {
	if nodes == nil {
		return nil
	}
	out := make([]string, 0, len(nodes.Nodes))
	for _, n := range nodes.Nodes {
		if n != nil {
			out = append(out, pick(n.TypeName, n.Name, n.Login, n.URL))
		}
	}
	return out
}

// contentFieldValues are the field value types whose value comes from the
// item's content rather than from the project.
var contentFieldValues = map[string]bool{
	"ProjectV2ItemFieldLabelValue":       true,
	"ProjectV2ItemFieldMilestoneValue":   true,
	"ProjectV2ItemFieldPullRequestValue": true,
	"ProjectV2ItemFieldRepositoryValue":  true,
	"ProjectV2ItemFieldUserValue":        true,
	"ProjectV2ItemFieldReviewerValue":    true,
}

// projectOwnedFieldValues are the field value types the project itself
// holds. A text value is the project's own unless its field is the item's
// title.
var projectOwnedFieldValues = map[string]bool{
	"ProjectV2ItemFieldDateValue":         true,
	"ProjectV2ItemFieldIterationValue":    true,
	"ProjectV2ItemFieldNumberValue":       true,
	"ProjectV2ItemFieldSingleSelectValue": true,
	"ProjectV2ItemFieldTextValue":         true,
}

func (v *gqlFieldValue) value() api.ProjectFieldValue {
	out := api.ProjectFieldValue{Type: v.TypeName}
	if f, ok := v.Field.field(); ok {
		out.Field = f
	}
	switch v.TypeName {
	case "ProjectV2ItemFieldDateValue":
		out.Date = v.Date
	case "ProjectV2ItemFieldIterationValue":
		out.Title, out.StartDate, out.Duration, out.IterationID = v.Title, v.StartDate, v.Duration, v.IterationID
	case "ProjectV2ItemFieldNumberValue":
		out.Number = v.Number
	case "ProjectV2ItemFieldSingleSelectValue":
		out.Name = v.Name
	case "ProjectV2ItemFieldTextValue":
		out.Text = v.Text
	case "ProjectV2ItemFieldLabelValue":
		out.Labels = names(v.Labels, func(_, name, _, _ string) string { return name })
	case "ProjectV2ItemFieldMilestoneValue":
		out.Milestone = &api.ProjectMilestone{}
		if v.Milestone != nil {
			*out.Milestone = api.ProjectMilestone{Title: v.Milestone.Title, Description: v.Milestone.Description, DueOn: v.Milestone.DueOn}
		}
	case "ProjectV2ItemFieldPullRequestValue":
		out.PullRequests = names(v.PullRequests, func(_, _, _, u string) string { return u })
	case "ProjectV2ItemFieldRepositoryValue":
		if v.Repository != nil {
			out.Repository = v.Repository.URL
		}
	case "ProjectV2ItemFieldUserValue":
		out.Users = names(v.Users, func(_, _, login, _ string) string { return login })
	case "ProjectV2ItemFieldReviewerValue":
		if v.Reviewers != nil {
			for _, n := range v.Reviewers.Nodes {
				if n == nil {
					continue
				}
				r := api.ProjectFieldReviewer{Type: n.TypeName}
				switch n.TypeName {
				case "Team":
					r.Name = n.Name
				case "User":
					r.Name = n.Login
				}
				out.Reviewers = append(out.Reviewers, r)
			}
		}
	}
	return out
}

// projectReader authorizes reads of the repositories behind project items,
// once per repository and permission.
type projectReader struct {
	service  *Service
	ctx      context.Context
	identity credservice.Identity
	readable map[string]bool
}

func (s *Service) newProjectReader(ctx context.Context, identity credservice.Identity) *projectReader {
	return &projectReader{service: s, ctx: ctx, identity: identity, readable: make(map[string]bool)}
}

// mayRead reports whether the identity may read perm on repo (owner/name as
// GitHub spells it). A missing grant is false; other failures are errors.
func (r *projectReader) mayRead(perm, repo string) (bool, error) {
	key := perm + "\x00" + strings.ToLower(repo)
	if ok, seen := r.readable[key]; seen {
		return ok, nil
	}
	owner, name, err := ValidateRepo(repo)
	if err != nil {
		r.readable[key] = false
		return false, nil
	}
	_, err = r.service.auth.Authorize(credservice.WithoutAutoDecide(r.ctx), r.identity, grants.Pair{Permission: perm,
		Target: grants.Target{Kind: grants.TargetRepo, Owner: owner, Repo: name}})
	var missing *credservice.MissingGrantError
	switch {
	case err == nil:
		r.readable[key] = true
	case errors.As(err, &missing):
		r.readable[key] = false
	default:
		return false, err
	}
	return r.readable[key], nil
}

// keepReadableProjects drops the project items (of an issue or pull
// request) whose project the identity may not read: their project titles
// and statuses would reveal projects it holds no github:projects:read for.
func (r *projectReader) keepReadableProjects(items []api.ProjectItem) ([]api.ProjectItem, error) {
	out := items[:0]
	for _, it := range items {
		login := it.Project.Owner.Login
		if !githubpolicy.ValidOwnerLogin(login) || it.Project.Number <= 0 || it.Project.Number > githubpolicy.MaxProjectNumber {
			continue
		}
		key := "project\x00" + strings.ToLower(login) + "/" + strconv.Itoa(it.Project.Number)
		ok, seen := r.readable[key]
		if !seen {
			_, err := r.service.auth.Authorize(credservice.WithoutAutoDecide(r.ctx), r.identity, githubpolicy.ProjectPair(githubpolicy.PermProjectsRead, login, it.Project.Number))
			var missing *credservice.MissingGrantError
			switch {
			case err == nil:
				ok = true
			case errors.As(err, &missing):
			default:
				return nil, err
			}
			r.readable[key] = ok
		}
		if ok {
			out = append(out, it)
		}
	}
	return out, nil
}

// item converts an item, redacting it when its content is in a repository
// the identity may not read.
func (r *projectReader) item(it *gqlProjectItem) (api.ProjectV2Item, error) {
	if it == nil || it.ID == "" {
		return api.ProjectV2Item{}, ErrUpstream
	}
	out := api.ProjectV2Item{ID: it.ID, FieldValues: []api.ProjectFieldValue{}}
	visible := true
	if c := it.Content; c != nil {
		switch c.TypeName {
		case "DraftIssue":
			out.ContentType, out.Title, out.Body, out.DraftID = c.TypeName, c.Title, c.Body, c.ID
		case "Issue", "PullRequest":
			if c.Repository == nil || c.Repository.NameWithOwner == "" {
				return api.ProjectV2Item{}, ErrUpstream
			}
			perm := githubpolicy.PermIssuesRead
			if c.TypeName == "PullRequest" {
				perm = githubpolicy.PermPullRequestsRead
			}
			ok, err := r.mayRead(perm, c.Repository.NameWithOwner)
			if err != nil {
				return api.ProjectV2Item{}, err
			}
			visible = ok
			if ok {
				out.ContentType, out.Title, out.Body, out.Number, out.URL = c.TypeName, c.Title, c.Body, c.Number, c.URL
				out.Repository = c.Repository.NameWithOwner
			}
		default:
			visible = false
		}
	} else {
		visible = false
	}
	if it.FieldValues != nil {
		if len(it.FieldValues.Nodes) > maxProjectFieldValues {
			return api.ProjectV2Item{}, ErrUpstream
		}
		for _, v := range it.FieldValues.Nodes {
			if v == nil {
				continue
			}
			if !visible {
				if !projectOwnedFieldValues[v.TypeName] || contentFieldValues[v.TypeName] ||
					v.Field == nil || v.Field.DataType == "TITLE" {
					continue
				}
			}
			fv := v.value()
			if v.TypeName == "ProjectV2ItemFieldPullRequestValue" {
				// Linked pull requests may be in other repositories:
				// only those the identity may read are shown, and a
				// value left with none is dropped like an unset one.
				prs, err := r.readablePullRequests(v.PullRequests)
				if err != nil {
					return api.ProjectV2Item{}, err
				}
				if len(prs) == 0 {
					continue
				}
				fv.PullRequests = prs
			}
			out.FieldValues = append(out.FieldValues, fv)
		}
	}
	return out, nil
}

// readablePullRequests returns the URLs of the linked pull requests the
// identity may read.
func (r *projectReader) readablePullRequests(nodes *gqlNameNodes) ([]string, error) {
	if nodes == nil {
		return nil, nil
	}
	var out []string
	for _, n := range nodes.Nodes {
		if n == nil || n.Repository == nil || n.Repository.NameWithOwner == "" {
			continue
		}
		ok, err := r.mayRead(githubpolicy.PermPullRequestsRead, n.Repository.NameWithOwner)
		if err != nil {
			return nil, err
		}
		if ok {
			out = append(out, n.URL)
		}
	}
	return out, nil
}

// authorizeProject authorizes perm on the project owner/number.
func (s *Service) authorizeProject(ctx context.Context, identity credservice.Identity, tool, perm, owner string, number int) (*credservice.AuthorizationResult, error) {
	if err := s.checkReady(); err != nil {
		return nil, err
	}
	if !githubpolicy.ValidOwnerLogin(owner) || number <= 0 || number > githubpolicy.MaxProjectNumber {
		return nil, ErrInvalidInput
	}
	auth, err := s.auth.Authorize(ctx, identity, githubpolicy.ProjectPair(perm, owner, number))
	if err != nil {
		s.logWarn(identity.Client(), "github_tool_denied", "tool", tool, "reason", auditlog.DenialAccessDenied)
		return nil, err
	}
	return auth, nil
}

// projectOwnerType resolves whether login is a user or an organization with
// gh's own query: GitHub answers NOT_FOUND for the type the login is not.
func projectOwnerType(notFound *GraphQLError, user, org *gqlProjectOwner) (string, error) {
	missing := func(name string) bool {
		if notFound == nil {
			return false
		}
		for _, e := range notFound.Errors {
			if len(e.Path) > 0 && e.Path[0] == name {
				return true
			}
		}
		return false
	}
	userMissing, orgMissing := missing("user") || user == nil, missing("organization") || org == nil
	switch {
	case userMissing && orgMissing:
		return "", errProjectOwnerMissing
	case orgMissing:
		return projectOwnerUser, nil
	case userMissing:
		return projectOwnerOrg, nil
	default:
		return "", errProjectOwnerUnknown
	}
}

const projectOwnerQuery = `query GatewayProjectOwner($login: String!) {
	user(login: $login) { login } organization(login: $login) { login } }`

type projectOwnerResponse struct {
	User *gqlProjectOwner `json:"user"`
	Org  *gqlProjectOwner `json:"organization"`
}

func (s *Service) resolveProjectOwner(ctx context.Context, auth *credservice.AuthorizationResult, tool, login string) (string, error) {
	var resp projectOwnerResponse
	notFound, err := s.graphQLNotFound(ctx, auth, tool, projectOwnerQuery, map[string]any{"login": login}, &resp)
	if err != nil {
		return "", err
	}
	return projectOwnerType(notFound, resp.User, resp.Org)
}

func projectOwnerField(ownerType string) string {
	if ownerType == projectOwnerUser {
		return "user"
	}
	return "organization"
}

// readProject reads the project owner/number of ownerType with selection
// added to its base fields.
func (s *Service) readProject(ctx context.Context, auth *credservice.AuthorizationResult, tool, ownerType, owner string, number int, decl, selection string, vars map[string]any) (*gqlProject, error) {
	all := map[string]any{"login": owner, "number": number}
	for k, v := range vars {
		all[k] = v
	}
	query := `query GatewayProject($login: String!, $number: Int!` + decl + `) { owner: ` + projectOwnerField(ownerType) +
		`(login: $login) { projectV2(number: $number) { ` + projectBaseSelection + ` ` + selection + ` } } }`
	var resp struct {
		Owner *struct {
			Project *gqlProject `json:"projectV2"`
		} `json:"owner"`
	}
	notFound, err := s.graphQLNotFound(ctx, auth, tool, query, all, &resp)
	if err != nil {
		return nil, err
	}
	if resp.Owner == nil {
		return nil, &APIError{StatusCode: http.StatusNotFound}
	}
	if notFound != nil || resp.Owner.Project == nil {
		return nil, &projectNumberNotFoundError{ownerType: ownerType}
	}
	return resp.Owner.Project, nil
}

// projectNumberNotFoundError: the owner exists but GitHub resolves no
// project with the number, or none Bxtion's credential can see.
// ownerType says which owner field GitHub reported it on, which gh names in
// its message.
type projectNumberNotFoundError struct{ ownerType string }

func (e *projectNumberNotFoundError) Error() string { return "github: project not found" }

// openProject authorizes perm on owner/number, resolves the owner's type and
// reads the project's base fields.
func (s *Service) openProject(ctx context.Context, identity credservice.Identity, tool, perm, owner string, number int) (*credservice.AuthorizationResult, string, api.Project, error) {
	auth, err := s.authorizeProject(ctx, identity, tool, perm, owner, number)
	if err != nil {
		return nil, "", api.Project{}, err
	}
	if err := credservice.AdmitAgentOperation(ctx, auth); err != nil {
		return nil, "", api.Project{}, err
	}
	ownerType, err := s.resolveProjectOwner(ctx, auth, tool, owner)
	if err != nil {
		return nil, "", api.Project{}, err
	}
	raw, err := s.readProject(ctx, auth, tool, ownerType, owner, number, "", "", nil)
	if err != nil {
		return nil, "", api.Project{}, err
	}
	p, err := raw.project(owner, number)
	return auth, ownerType, p, err
}

func validProjectLimit(n int) bool { return n > 0 && n <= api.MaxProjectLimit }

func pageFirst(limit, have int) int { return min(limit-have, collectionPageSize) }

// ProjectView reads one project and, with IncludeFields, its first page of
// fields, as gh's project view does (github:projects:read).
func (s *Service) ProjectView(ctx context.Context, identity credservice.Identity, in api.ProjectViewInput) (*api.Project, error) {
	ctx, endOperation := credservice.WithOperation(ctx)
	defer endOperation()
	const tool = "project_view"
	auth, err := s.authorizeProject(ctx, identity, tool, githubpolicy.PermProjectsRead, in.Owner, in.Number)
	if err != nil {
		return nil, err
	}
	if err := credservice.AdmitAgentOperation(ctx, auth); err != nil {
		return nil, err
	}
	ownerType, err := s.resolveProjectOwner(ctx, auth, tool, in.Owner)
	if err != nil {
		return nil, err
	}
	selection := ""
	if in.IncludeFields {
		selection = connectionSelection("fieldPage", "fields { nodes { "+projectFieldSelection+" } }", "")
	}
	raw, err := s.readProject(ctx, auth, tool, ownerType, in.Owner, in.Number, "", selection, nil)
	if err != nil {
		return nil, err
	}
	p, err := raw.project(in.Owner, in.Number)
	if err != nil {
		return nil, err
	}
	if in.IncludeFields {
		if raw.FieldPage == nil || raw.FieldPage.Page == nil || raw.FieldPage.Page.Next == nil {
			return nil, ErrUpstream
		}
		for _, f := range raw.FieldPage.Nodes {
			field, ok := f.field()
			if !ok {
				return nil, ErrUpstream
			}
			p.Fields = append(p.Fields, field)
		}
		p.FieldsHasNextPage = *raw.FieldPage.Page.Next
	}
	if isAuthEnded(auth) {
		return nil, credservice.ErrAccessDenied
	}
	return &p, nil
}

// ProjectFieldList reads at most Limit fields of a project, as gh's
// project field-list does (github:projects:read).
func (s *Service) ProjectFieldList(ctx context.Context, identity credservice.Identity, in api.ProjectListPageInput) (*api.Project, error) {
	ctx, endOperation := credservice.WithOperation(ctx)
	defer endOperation()
	const tool = "project_field_list"
	if !validProjectLimit(in.Limit) {
		return nil, ErrInvalidInput
	}
	auth, err := s.authorizeProject(ctx, identity, tool, githubpolicy.PermProjectsRead, in.Owner, in.Number)
	if err != nil {
		return nil, err
	}
	if err := credservice.AdmitAgentOperation(ctx, auth); err != nil {
		return nil, err
	}
	ownerType, err := s.resolveProjectOwner(ctx, auth, tool, in.Owner)
	if err != nil {
		return nil, err
	}
	var out api.Project
	cursor := ""
	for page := 0; ; page++ {
		if page >= maxCollectionPages {
			return nil, errResultLimit
		}
		vars := map[string]any{"first": pageFirst(in.Limit, len(out.Fields))}
		decl, after := ", $first: Int!", ""
		if cursor != "" {
			decl, after = decl+", $after: String!", ", after: $after"
			vars["after"] = cursor
		}
		selection := "fieldPage: fields(first: $first" + after + ") { totalCount pageInfo { hasNextPage endCursor } nodes { " + projectFieldSelection + " } }"
		raw, err := s.readProject(ctx, auth, tool, ownerType, in.Owner, in.Number, decl, selection, vars)
		if err != nil {
			return nil, err
		}
		p, err := raw.project(in.Owner, in.Number)
		if err != nil {
			return nil, err
		}
		if page == 0 {
			out = p
		} else if p.ID != out.ID {
			return nil, ErrUpstream
		}
		next, end, err := connectionPage(raw.FieldPage)
		if err != nil {
			return nil, err
		}
		for _, f := range raw.FieldPage.Nodes {
			field, ok := f.field()
			if !ok {
				return nil, ErrUpstream
			}
			out.Fields = append(out.Fields, field)
		}
		out.FieldsHasNextPage = next
		if !next || len(out.Fields) >= in.Limit {
			break
		}
		cursor = end
	}
	if isAuthEnded(auth) {
		return nil, credservice.ErrAccessDenied
	}
	return &out, nil
}

// connectionPage checks a connection's page info and returns whether there
// is a next page and its cursor.
func connectionPage[T any](c *graphConnection[T]) (bool, string, error) {
	if c == nil || c.Page == nil || c.Page.Next == nil || c.Total == nil || *c.Total < 0 || len(c.Nodes) > collectionPageSize {
		return false, "", ErrUpstream
	}
	if !*c.Page.Next {
		return false, "", nil
	}
	if c.Page.Cursor == nil || *c.Page.Cursor == "" || len(c.Nodes) == 0 {
		return false, "", ErrUpstream
	}
	return true, *c.Page.Cursor, nil
}

// ProjectItemList reads at most Limit items of a project with its first
// page of fields, as gh's project item-list does without --query
// (github:projects:read). Items from repositories the identity may not read
// are redacted.
func (s *Service) ProjectItemList(ctx context.Context, identity credservice.Identity, in api.ProjectListPageInput) (*api.Project, error) {
	ctx, endOperation := credservice.WithOperation(ctx)
	defer endOperation()
	const tool = "project_item_list"
	if !validProjectLimit(in.Limit) {
		return nil, ErrInvalidInput
	}
	auth, err := s.authorizeProject(ctx, identity, tool, githubpolicy.PermProjectsRead, in.Owner, in.Number)
	if err != nil {
		return nil, err
	}
	if err := credservice.AdmitAgentOperation(ctx, auth); err != nil {
		return nil, err
	}
	ownerType, err := s.resolveProjectOwner(ctx, auth, tool, in.Owner)
	if err != nil {
		return nil, err
	}
	reader := s.newProjectReader(ctx, identity)
	var out api.Project
	cursor := ""
	for page := 0; ; page++ {
		if page >= maxCollectionPages {
			return nil, errResultLimit
		}
		vars := map[string]any{"first": pageFirst(in.Limit, len(out.Items))}
		decl, after := ", $first: Int!", ""
		if cursor != "" {
			decl, after = decl+", $after: String!", ", after: $after"
			vars["after"] = cursor
		}
		selection := "itemPage: items(first: $first" + after + ") { totalCount pageInfo { hasNextPage endCursor } nodes { " + projectItemSelection + " } }"
		if page == 0 {
			selection += " " + connectionSelection("fieldPage", "fields { nodes { "+projectFieldSelection+" } }", "")
		}
		raw, err := s.readProject(ctx, auth, tool, ownerType, in.Owner, in.Number, decl, selection, vars)
		if err != nil {
			return nil, err
		}
		p, err := raw.project(in.Owner, in.Number)
		if err != nil {
			return nil, err
		}
		if page == 0 {
			out = p
			if raw.FieldPage == nil || raw.FieldPage.Page == nil || raw.FieldPage.Page.Next == nil {
				return nil, ErrUpstream
			}
			for _, f := range raw.FieldPage.Nodes {
				field, ok := f.field()
				if !ok {
					return nil, ErrUpstream
				}
				out.Fields = append(out.Fields, field)
			}
			out.FieldsHasNextPage = *raw.FieldPage.Page.Next
		} else if p.ID != out.ID {
			return nil, ErrUpstream
		}
		next, end, err := connectionPage(raw.ItemPage)
		if err != nil {
			return nil, err
		}
		for _, it := range raw.ItemPage.Nodes {
			item, err := reader.item(it)
			if err != nil {
				return nil, err
			}
			out.Items = append(out.Items, item)
		}
		if err := countResultBytes(out.Items); err != nil {
			return nil, err
		}
		if !next || len(out.Items) >= in.Limit {
			break
		}
		cursor = end
	}
	if isAuthEnded(auth) {
		return nil, credservice.ErrAccessDenied
	}
	return &out, nil
}

func countResultBytes(v any) error {
	raw, err := strictjson.Marshal(v)
	if err != nil {
		return err
	}
	if len(raw) > api.MaxResultBytes {
		return errResultLimit
	}
	return nil
}

// ProjectList lists the projects of an owner the identity may read, as
// gh's project list does: at most Limit of them, in GitHub's order (closed
// ones included). Bxtion reads the owner's projects only when the
// identity holds a grant or standing rule that can cover one of them, and
// returns only the projects it may read (github:projects:read on each).
func (s *Service) ProjectList(ctx context.Context, identity credservice.Identity, in api.ProjectListInput) (*api.ProjectListResult, error) {
	ctx, endOperation := credservice.WithOperation(ctx)
	defer endOperation()
	const tool = "project_list"
	if err := s.checkReady(); err != nil {
		return nil, err
	}
	if !githubpolicy.ValidOwnerLogin(in.Owner) || !validProjectLimit(in.Limit) {
		return nil, ErrInvalidInput
	}
	covered, err := s.projectOwnerCovered(ctx, identity, in.Owner)
	if err != nil {
		return nil, err
	}
	if !covered {
		s.logWarn(identity.Client(), "github_tool_denied", "tool", tool, "reason", auditlog.DenialAccessDenied)
		return nil, errProjectNoCoverage
	}

	lookup := func(query string, vars map[string]any, out any) (*GraphQLError, error) {
		return s.graphQLWith(identity.Client(), "", "", tool, query, vars, out, func(payload, envelope any, header *http.Header) error {
			return s.lookupJSON(ctx, identity.Client(), tool, payload, envelope, header)
		})
	}
	var ownerResp projectOwnerResponse
	notFound, err := lookup(projectOwnerQuery, map[string]any{"login": in.Owner}, &ownerResp)
	if err != nil {
		return nil, err
	}
	ownerType, err := projectOwnerType(notFound, ownerResp.User, ownerResp.Org)
	if err != nil {
		return nil, err
	}

	// The listing is filtered by the identity's grants and standing rules
	// as Capabilities reports them, without authorizing each project: an
	// authorization would hold a standing access record per project the
	// listing merely counts.
	caps, err := s.auth.Capabilities(ctx, identity)
	if err != nil {
		return nil, err
	}
	var out *api.ProjectListResult
	if projectOwnerFullyReadable(caps, in.Owner) {
		out, err = projectListAll(lookup, ownerType, in)
	} else {
		out, err = projectListNumbers(lookup, ownerType, in, projectReadableNumbers(caps, in.Owner))
	}
	if err != nil {
		return nil, err
	}
	if err := countResultBytes(out); err != nil {
		return nil, err
	}
	return out, nil
}

// projectReadableByCaps reports whether a live grant or a standing rule of
// caps covers pair, as Authorize would grant it, without using either.
type projectLookup func(query string, vars map[string]any, out any) (*GraphQLError, error)

type projectListPage struct {
	Owner *struct {
		Login    string                       `json:"login"`
		Projects *graphConnection[gqlProject] `json:"projectsV2"`
	} `json:"owner"`
}

// projectListPageOf reads one page of first projects of in.Owner after
// cursor, with selection for each project.
func projectListPageOf(lookup projectLookup, ownerType string, in api.ProjectListInput, cursor string, first int, selection string) (*projectListPage, bool, string, error) {
	vars := map[string]any{"login": in.Owner, "first": first}
	decl, after := "", ""
	if cursor != "" {
		decl, after = ", $after: String!", ", after: $after"
		vars["after"] = cursor
	}
	query := `query GatewayProjectList($login: String!, $first: Int!` + decl + `) { owner: ` + projectOwnerField(ownerType) +
		`(login: $login) { login projectsV2(first: $first` + after + `) { totalCount pageInfo { hasNextPage endCursor } nodes { ` +
		selection + ` } } } }`
	var resp projectListPage
	notFound, err := lookup(query, vars, &resp)
	if err != nil {
		return nil, false, "", err
	}
	if notFound != nil || resp.Owner == nil {
		return nil, false, "", &APIError{StatusCode: http.StatusNotFound}
	}
	if !strings.EqualFold(resp.Owner.Login, in.Owner) {
		return nil, false, "", ErrUpstream
	}
	next, end, err := connectionPage(resp.Owner.Projects)
	if err != nil {
		return nil, false, "", err
	}
	for _, raw := range resp.Owner.Projects.Nodes {
		if raw == nil {
			return nil, false, "", ErrUpstream
		}
	}
	return &resp, next, end, nil
}

// projectListAll lists an owner whose every project the identity may read
// as cli/cli v2.107.0 pkg/cmd/project/shared/queries Client.Projects does:
// pages of at most 100 until the limit, with the owner's count of projects.
func projectListAll(lookup projectLookup, ownerType string, in api.ProjectListInput) (*api.ProjectListResult, error) {
	out := &api.ProjectListResult{Projects: []api.Project{}}
	cursor := ""
	first := min(in.Limit, collectionPageSize)
	for {
		page, next, end, err := projectListPageOf(lookup, ownerType, in, cursor, first, projectBaseSelection)
		if err != nil {
			return nil, err
		}
		out.OwnerLogin = page.Owner.Login
		out.TotalCount = *page.Owner.Projects.Total
		for _, raw := range page.Owner.Projects.Nodes {
			p, err := raw.project(in.Owner, raw.Number)
			if err != nil {
				return nil, err
			}
			out.Projects = append(out.Projects, p)
		}
		if !next || len(out.Projects) >= in.Limit {
			break
		}
		if len(out.Projects)+collectionPageSize > in.Limit {
			first = in.Limit - len(out.Projects)
		}
		cursor = end
	}
	if len(out.Projects) > in.Limit {
		return nil, ErrUpstream
	}
	return out, nil
}

// projectLookupBatch is the number of projects read by number in one query.
const projectLookupBatch = 50

// maxProjectScanPages bounds the pages of project numbers (100 each) read
// to order an owner's readable projects as GitHub lists them.
const maxProjectScanPages = 1000

// projectListNumbers lists the projects of an owner the identity may read
// only by number. Each is read by number, so the count is exact however
// many projects the owner has; the owner's projects are then read, numbers
// only, in GitHub's order until the listed ones are placed.
func projectListNumbers(lookup projectLookup, ownerType string, in api.ProjectListInput, numbers []int) (*api.ProjectListResult, error) {
	out := &api.ProjectListResult{Projects: []api.Project{}}
	found := map[int]api.Project{}
	for start := 0; start < len(numbers); start += projectLookupBatch {
		batch := numbers[start:min(start+projectLookupBatch, len(numbers))]
		var sel strings.Builder
		for i, n := range batch {
			fmt.Fprintf(&sel, " p%d: projectV2(number: %d) { %s }", i, n, projectBaseSelection)
		}
		query := `query GatewayProjectNumbers($login: String!) { owner: ` + projectOwnerField(ownerType) +
			`(login: $login) { login` + sel.String() + ` } }`
		var resp struct {
			Owner map[string]json.RawMessage `json:"owner"`
		}
		if _, err := lookup(query, map[string]any{"login": in.Owner}, &resp); err != nil {
			return nil, err
		}
		if resp.Owner == nil {
			return nil, &APIError{StatusCode: http.StatusNotFound}
		}
		for i, n := range batch {
			raw, ok := resp.Owner[fmt.Sprintf("p%d", i)]
			if !ok || string(raw) == "null" {
				continue
			}
			var gp gqlProject
			if err := json.Unmarshal(raw, &gp); err != nil {
				return nil, ErrUpstream
			}
			p, err := gp.project(in.Owner, n)
			if err != nil {
				return nil, err
			}
			found[n] = p
		}
	}
	out.TotalCount = len(found)
	want := min(in.Limit, len(found))
	cursor := ""
	for page := 0; ; page++ {
		if page >= maxProjectScanPages {
			return nil, errResultLimit
		}
		resp, next, end, err := projectListPageOf(lookup, ownerType, in, cursor, collectionPageSize, "number")
		if err != nil {
			return nil, err
		}
		out.OwnerLogin = resp.Owner.Login
		if *resp.Owner.Projects.Total > 0 && len(found) == 0 && out.TotalCount == 0 {
			return nil, errProjectsNoneReadable
		}
		for _, raw := range resp.Owner.Projects.Nodes {
			if p, ok := found[raw.Number]; ok && len(out.Projects) < want {
				out.Projects = append(out.Projects, p)
				delete(found, raw.Number)
			}
		}
		if !next || len(out.Projects) >= want {
			break
		}
		cursor = end
	}
	return out, nil
}

// projectOwnerFullyReadable reports whether a standing rule lets the
// identity read every project of owner.
func projectOwnerFullyReadable(caps *credservice.CapabilitiesResult, owner string) bool {
	login := strings.ToLower(owner)
	for _, r := range caps.Standing {
		if !githubpolicy.IsProjectPermission(r.Permission) || !githubpolicy.ProjectRuleCoversAllOfOwner(r.Target, login) {
			continue
		}
		_, rule, err := githubpolicy.ParseRule(r.Permission, r.Target, nil)
		if err != nil {
			continue
		}
		if _, ok := rule.StandingPair(r.Permission, caps.Name, githubpolicy.ProjectPair(githubpolicy.PermProjectsRead, login, 1)); ok {
			return true
		}
	}
	return false
}

// projectReadableNumbers is the sorted project numbers of owner that the
// identity's grants and single-project standing rules let it read.
func projectReadableNumbers(caps *credservice.CapabilitiesResult, owner string) []int {
	login := strings.ToLower(owner)
	seen := map[int]bool{}
	for _, g := range caps.LiveGrants {
		for _, p := range g.Pairs {
			if githubpolicy.IsProjectPermission(p.Permission) && p.Target.Kind == grants.TargetProject && p.Target.Owner == login {
				seen[p.Target.ProjectNumber] = true
			}
		}
	}
	for _, r := range caps.Standing {
		if !githubpolicy.IsProjectPermission(r.Permission) {
			continue
		}
		if n, ok := githubpolicy.ProjectRuleNumber(r.Target, login); ok {
			seen[n] = true
		}
	}
	var out []int
	for n := range seen {
		if projectReadableByCaps(caps, githubpolicy.ProjectPair(githubpolicy.PermProjectsRead, login, n)) {
			out = append(out, n)
		}
	}
	sort.Ints(out)
	return out
}

func projectReadableByCaps(caps *credservice.CapabilitiesResult, pair grants.Pair) bool {
	for _, g := range caps.LiveGrants {
		for _, held := range g.Pairs {
			if grants.Covers(held, pair) {
				return true
			}
		}
	}
	for _, r := range caps.Standing {
		if !githubpolicy.IsProjectPermission(r.Permission) {
			continue
		}
		_, rule, err := githubpolicy.ParseRule(r.Permission, r.Target, nil)
		if err != nil {
			continue
		}
		if _, ok := rule.StandingPair(r.Permission, caps.Name, pair); ok {
			return true
		}
	}
	return false
}

// projectOwnerCovered reports whether the identity holds a live grant on a
// project of owner, or a standing rule that covers one.
func (s *Service) projectOwnerCovered(ctx context.Context, identity credservice.Identity, owner string) (bool, error) {
	caps, err := s.auth.Capabilities(ctx, identity)
	if err != nil {
		return false, err
	}
	login := strings.ToLower(owner)
	for _, g := range caps.LiveGrants {
		for _, p := range g.Pairs {
			if githubpolicy.IsProjectPermission(p.Permission) && p.Target.Kind == grants.TargetProject && p.Target.Owner == login {
				return true, nil
			}
		}
	}
	for _, r := range caps.Standing {
		if githubpolicy.IsProjectPermission(r.Permission) && githubpolicy.ProjectRuleCoversOwner(r.Target, login) {
			return true, nil
		}
	}
	return false, nil
}

// lookupJSON posts payload to GitHub's GraphQL endpoint for an operation
// that is not dispatched under one grant (listing an owner's projects to
// filter them by grant). Only the response the caller filters reaches the
// agent.
func (s *Service) lookupJSON(ctx context.Context, client, tool string, payload, envelope any, header *http.Header) error {
	ghCfg, baseURL, err := s.githubConfig()
	if err != nil {
		return err
	}
	endpoint, err := s.buildEndpointURL(baseURL, []string{"graphql"}, nil)
	if err != nil {
		return err
	}
	body, err := marshalRequestBody(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("%w: build request", ErrUpstream)
	}
	// Never log request headers or credentials injected here.
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(ghCfg.Token.Reveal()))
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", githubAPIVersion)
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.apiClient.Do(req)
	if err != nil {
		s.logWarn(client, "github_tool_call", "tool", tool, "status", 0, "code", "upstream_error")
		if errors.Is(err, ErrRedirectBlocked) {
			return ErrRedirectBlocked
		}
		return ErrUpstream
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxAPIResponseBytes+1))
	if err != nil {
		s.logWarn(client, "github_tool_call", "tool", tool, "status", resp.StatusCode, "code", "read_error")
		return ErrUpstream
	}
	if int64(len(raw)) > maxAPIResponseBytes {
		s.logWarn(client, "github_tool_call", "tool", tool, "status", resp.StatusCode, "code", "response_too_large")
		return fmt.Errorf("%w: %w", ErrUpstream, errResultLimit)
	}
	if resp.StatusCode >= 400 {
		s.logWarn(client, "github_tool_call", "tool", tool, "status", resp.StatusCode)
		return newGitHubAPIError(resp, raw)
	}
	s.logInfo(client, "github_tool_call", "tool", tool, "status", resp.StatusCode)
	if err := strictjson.Unmarshal(raw, envelope); err != nil {
		return fmt.Errorf("%w: decode response: %w", ErrUpstream, err)
	}
	*header = resp.Header
	return nil
}

// itemURL is an issue or pull request URL on github.com, as gh's item-add
// and item-edit take it.
type itemURL struct {
	Owner, Repo string
	PullRequest bool
	Number      int
}

var reItemURLPath = regexp.MustCompile(`^/([^/]+)/([^/]+)/(issues|pull)/([1-9][0-9]{0,9})$`)

// ParseItemURL parses https://github.com/OWNER/REPO/issues/N or
// .../pull/N. Anything else is ErrInvalidInput.
func ParseItemURL(raw string) (itemURL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host != "github.com" || u.User != nil ||
		u.RawQuery != "" || u.Fragment != "" || u.RawPath != "" || u.Opaque != "" {
		return itemURL{}, ErrInvalidInput
	}
	m := reItemURLPath.FindStringSubmatch(u.Path)
	if m == nil {
		return itemURL{}, ErrInvalidInput
	}
	owner, repo, err := ValidateRepo(m[1] + "/" + m[2])
	if err != nil {
		return itemURL{}, ErrInvalidInput
	}
	n, err := strconv.Atoi(m[4])
	if err != nil || !validNumber(n) {
		return itemURL{}, ErrInvalidInput
	}
	return itemURL{Owner: owner, Repo: repo, PullRequest: m[3] == "pull", Number: n}, nil
}

func (u itemURL) String() string {
	kind := "issues"
	if u.PullRequest {
		kind = "pull"
	}
	return "https://github.com/" + u.Owner + "/" + u.Repo + "/" + kind + "/" + strconv.Itoa(u.Number)
}

func itemReadPermission(pr bool) string {
	if pr {
		return githubpolicy.PermPullRequestsRead
	}
	return githubpolicy.PermIssuesRead
}

type gqlResource struct {
	TypeName   string `json:"__typename"`
	ID         string `json:"id"`
	Number     int    `json:"number"`
	Repository *struct {
		NameWithOwner string `json:"nameWithOwner"`
	} `json:"repository"`
	ProjectItems *struct {
		Nodes []*struct {
			ID      string `json:"id"`
			Project *struct {
				ID string `json:"id"`
			} `json:"project"`
		} `json:"nodes"`
	} `json:"projectItems"`
}

// resolveItem authorizes read of the issue or pull request at raw (by the
// URL's kind), resolves it and checks it is the issue or pull request the
// URL names. When GitHub resolves an issues/ URL to a pull request (or the
// reverse), read of the resolved kind is authorized too. The returned
// authorization is the repository read the item is dispatched under.
func (s *Service) resolveItem(ctx context.Context, identity credservice.Identity, projectAuth *credservice.AuthorizationResult, tool, raw string, selection string) (*gqlResource, *credservice.AuthorizationResult, error) {
	u, err := ParseItemURL(raw)
	if err != nil {
		return nil, nil, err
	}
	pair := func(pr bool) grants.Pair {
		return grants.Pair{Permission: itemReadPermission(pr), Target: grants.Target{Kind: grants.TargetRepo, Owner: u.Owner, Repo: u.Repo}}
	}
	repoAuth, err := s.authorizePair(ctx, identity, tool, pair(u.PullRequest))
	if err != nil {
		return nil, nil, err
	}
	if repoAuth.SessionID != projectAuth.SessionID || isAuthEnded(projectAuth) {
		return nil, nil, credservice.ErrAccessDenied
	}
	if err := credservice.AdmitAgentOperation(ctx, projectAuth, repoAuth); err != nil {
		return nil, nil, err
	}
	query := `query GatewayProjectResource($url: URI!) { resource(url: $url) { __typename
		... on Issue { id number repository { nameWithOwner } ` + selection + ` }
		... on PullRequest { id number repository { nameWithOwner } ` + selection + ` } } }`
	var resp struct {
		Resource *gqlResource `json:"resource"`
	}
	guarded := context.WithValue(ctx, companionAuthKey{}, projectAuth)
	notFound, err := s.graphQLNotFound(guarded, repoAuth, tool, query, map[string]any{"url": u.String()}, &resp)
	if err != nil {
		return nil, nil, err
	}
	if notFound != nil {
		return nil, nil, errProjectResourceMissing
	}
	res := resp.Resource
	if res == nil || (res.TypeName != "Issue" && res.TypeName != "PullRequest") {
		return nil, nil, errProjectResourceMissing
	}
	if res.ID == "" || res.Number != u.Number || res.Repository == nil ||
		!strings.EqualFold(res.Repository.NameWithOwner, u.Owner+"/"+u.Repo) {
		return nil, nil, ErrUpstream
	}
	if isPR := res.TypeName == "PullRequest"; isPR != u.PullRequest {
		other, err := s.authorizePair(ctx, identity, tool, pair(isPR))
		if err != nil {
			return nil, nil, err
		}
		if other.SessionID != projectAuth.SessionID {
			return nil, nil, credservice.ErrAccessDenied
		}
		repoAuth = other
	}
	return res, repoAuth, nil
}

// ProjectItemFind finds the item of the issue or pull request at URL on a
// project, as gh's item-edit does for --url (github:projects:read, and read
// of the issue or pull request).
func (s *Service) ProjectItemFind(ctx context.Context, identity credservice.Identity, in api.ProjectItemFindInput) (*api.ProjectItemFindResult, error) {
	ctx, endOperation := credservice.WithOperation(ctx)
	defer endOperation()
	const tool = "project_item_find"
	if _, err := ParseItemURL(in.URL); err != nil {
		return nil, err
	}
	auth, _, p, err := s.openProject(ctx, identity, tool, githubpolicy.PermProjectsRead, in.Owner, in.Number)
	if err != nil {
		return nil, err
	}
	res, _, err := s.resolveItem(ctx, identity, auth, tool, in.URL, `projectItems(first: 100) { nodes { id project { id } } }`)
	if err != nil {
		return nil, err
	}
	out := &api.ProjectItemFindResult{ProjectID: p.ID}
	if res.ProjectItems == nil {
		return nil, ErrUpstream
	}
	for _, n := range res.ProjectItems.Nodes {
		if n != nil && n.Project != nil && n.Project.ID == p.ID && n.ID != "" {
			out.ItemID, out.InProject = n.ID, true
			break
		}
	}
	if isAuthEnded(auth) {
		return nil, credservice.ErrAccessDenied
	}
	return out, nil
}

// projectItemMutation runs mutation, answering missing when GitHub
// resolves no node it names (nil: a plain not-found).
func (s *Service) projectItemMutation(ctx context.Context, auth *credservice.AuthorizationResult, identity credservice.Identity, tool, mutation, field string, input map[string]any, missing error) (*api.ProjectV2ItemResult, error) {
	query := `mutation GatewayProjectItem($input: ` + mutationInputType(mutation) + `!) { result: ` + mutation +
		`(input: $input) { item: ` + field + ` { ` + projectItemSelection + ` } } }`
	var resp struct {
		Result *struct {
			Item *gqlProjectItem `json:"item"`
		} `json:"result"`
	}
	notFound, err := s.graphQLNotFound(ctx, auth, tool, query, map[string]any{"input": input}, &resp)
	if err != nil {
		return nil, err
	}
	if notFound != nil {
		if missing != nil {
			return nil, missing
		}
		return nil, &APIError{StatusCode: http.StatusNotFound}
	}
	if resp.Result == nil || resp.Result.Item == nil {
		return nil, ErrUpstream
	}
	item, err := s.newProjectReader(ctx, identity).item(resp.Result.Item)
	if err != nil {
		return nil, err
	}
	return &api.ProjectV2ItemResult{Item: item}, nil
}

func mutationInputType(mutation string) string {
	return strings.ToUpper(mutation[:1]) + mutation[1:] + "Input"
}

// ProjectItemAdd adds the issue or pull request at URL to a project
// (github:projects:write, and read of the issue or pull request).
func (s *Service) ProjectItemAdd(ctx context.Context, identity credservice.Identity, in api.ProjectItemAddInput) (*api.ProjectV2ItemResult, error) {
	ctx, endOperation := credservice.WithOperation(ctx)
	defer endOperation()
	const tool = "project_item_add"
	if _, err := ParseItemURL(in.URL); err != nil {
		return nil, err
	}
	auth, _, p, err := s.openProject(ctx, identity, tool, githubpolicy.PermProjectsWrite, in.Owner, in.Number)
	if err != nil {
		return nil, err
	}
	res, repoAuth, err := s.resolveItem(ctx, identity, auth, tool, in.URL, "")
	if err != nil {
		return nil, err
	}
	guarded := context.WithValue(ctx, companionAuthKey{}, repoAuth)
	return s.projectItemMutation(guarded, auth, identity, tool, "addProjectV2ItemById", "item",
		map[string]any{"projectId": p.ID, "contentId": res.ID}, nil)
}

// ProjectItemCreate creates a draft issue on a project
// (github:projects:write).
func (s *Service) ProjectItemCreate(ctx context.Context, identity credservice.Identity, in api.ProjectItemCreateInput) (*api.ProjectV2ItemResult, error) {
	ctx, endOperation := credservice.WithOperation(ctx)
	defer endOperation()
	const tool = "project_item_create"
	if !validProjectText(in.Title) || !validProjectText(in.Body) {
		return nil, ErrInvalidInput
	}
	auth, _, p, err := s.openProject(ctx, identity, tool, githubpolicy.PermProjectsWrite, in.Owner, in.Number)
	if err != nil {
		return nil, err
	}
	return s.projectItemMutation(ctx, auth, identity, tool, "addProjectV2DraftIssue", "projectItem",
		map[string]any{"projectId": p.ID, "title": in.Title, "body": in.Body}, nil)
}

// validProjectText accepts text gh sends as given: valid UTF-8, bounded by
// the request size.
func validProjectText(s string) bool { return utf8.ValidString(s) }

var reNodeID = regexp.MustCompile(`^[A-Za-z0-9_=-]{1,256}$`)

func validNodeID(id string) bool { return reNodeID.MatchString(id) }

// ProjectItemArchive archives (Undo: unarchives) an item of a project
// (github:projects:write).
func (s *Service) ProjectItemArchive(ctx context.Context, identity credservice.Identity, in api.ProjectItemInput) (*api.ProjectV2ItemResult, error) {
	ctx, endOperation := credservice.WithOperation(ctx)
	defer endOperation()
	const tool = "project_item_archive"
	if !validNodeID(in.ItemID) {
		return nil, ErrInvalidInput
	}
	auth, _, p, err := s.openProject(ctx, identity, tool, githubpolicy.PermProjectsWrite, in.Owner, in.Number)
	if err != nil {
		return nil, err
	}
	mutation := "archiveProjectV2Item"
	if in.Undo {
		mutation = "unarchiveProjectV2Item"
	}
	return s.projectItemMutation(ctx, auth, identity, tool, mutation, "item",
		map[string]any{"projectId": p.ID, "itemId": in.ItemID}, errProjectItemMissing)
}

// ProjectItemDelete deletes an item from a project (github:projects:write).
func (s *Service) ProjectItemDelete(ctx context.Context, identity credservice.Identity, in api.ProjectItemInput) (*api.ProjectItemDeleteResult, error) {
	ctx, endOperation := credservice.WithOperation(ctx)
	defer endOperation()
	const tool = "project_item_delete"
	if !validNodeID(in.ItemID) || in.Undo {
		return nil, ErrInvalidInput
	}
	auth, _, p, err := s.openProject(ctx, identity, tool, githubpolicy.PermProjectsWrite, in.Owner, in.Number)
	if err != nil {
		return nil, err
	}
	const query = `mutation GatewayProjectItemDelete($input: DeleteProjectV2ItemInput!) {
		deleteProjectV2Item(input: $input) { deletedItemId } }`
	var resp struct {
		Result *struct {
			DeletedItemID string `json:"deletedItemId"`
		} `json:"deleteProjectV2Item"`
	}
	notFound, err := s.graphQLNotFound(ctx, auth, tool, query, map[string]any{"input": map[string]any{"projectId": p.ID, "itemId": in.ItemID}}, &resp)
	if err != nil {
		return nil, err
	}
	if notFound != nil {
		return nil, errProjectItemMissing
	}
	if resp.Result == nil || resp.Result.DeletedItemID == "" {
		return nil, ErrUpstream
	}
	return &api.ProjectItemDeleteResult{DeletedItemID: resp.Result.DeletedItemID}, nil
}

type gqlNodeProject struct {
	Number int             `json:"number"`
	Owner  gqlProjectOwner `json:"owner"`
}

// authorizeProjectNode authorizes github:projects:write on the project a
// node ID names: a project ID, or a draft issue's ID (the project of its
// item). The node is looked up first: the agent names it only by ID.
func (s *Service) authorizeProjectNode(ctx context.Context, identity credservice.Identity, tool, id string, draft bool) (*credservice.AuthorizationResult, *gqlNodeLookup, error) {
	if err := s.checkReady(); err != nil {
		return nil, nil, err
	}
	if !validNodeID(id) {
		return nil, nil, ErrInvalidInput
	}
	covered, err := s.projectAnyCovered(ctx, identity)
	if err != nil {
		return nil, nil, err
	}
	if !covered {
		s.logWarn(identity.Client(), "github_tool_denied", "tool", tool, "reason", auditlog.DenialAccessDenied)
		return nil, nil, errProjectNoCoverage
	}
	query := `query GatewayProjectNode($id: ID!) { node(id: $id) { __typename
		... on ProjectV2 { id number owner { __typename ... on User { login } ... on Organization { login } } } } }`
	if draft {
		query = `query GatewayProjectNode($id: ID!) { node(id: $id) { __typename
			... on DraftIssue { id title body projectV2Items(first: 1) { nodes { project { id number
				owner { __typename ... on User { login } ... on Organization { login } } } } } } } }`
	}
	var resp struct {
		Node *gqlNodeLookup `json:"node"`
	}
	notFound, err := s.graphQLWith(identity.Client(), "", "", tool, query, map[string]any{"id": id}, &resp, func(payload, envelope any, header *http.Header) error {
		return s.lookupJSON(ctx, identity.Client(), tool, payload, envelope, header)
	})
	if err != nil {
		return nil, nil, err
	}
	n := resp.Node
	if notFound != nil || n == nil {
		if draft {
			return nil, nil, errProjectDraftMissing
		}
		return nil, nil, errProjectIDMissing
	}
	var proj *gqlNodeProject
	switch {
	case !draft && n.TypeName == "ProjectV2":
		proj = &gqlNodeProject{Number: n.Number, Owner: n.Owner}
		n.ProjectID = n.ID
	case draft && n.TypeName == "DraftIssue":
		if n.Items == nil || len(n.Items.Nodes) != 1 || n.Items.Nodes[0] == nil || n.Items.Nodes[0].Project == nil {
			return nil, nil, &APIError{StatusCode: http.StatusNotFound}
		}
		pr := n.Items.Nodes[0].Project
		proj = &gqlNodeProject{Number: pr.Number, Owner: pr.Owner}
		n.ProjectID = pr.ID
	default:
		return nil, nil, &APIError{StatusCode: http.StatusNotFound}
	}
	if n.ID != id || n.ProjectID == "" || !githubpolicy.ValidOwnerLogin(proj.Owner.Login) ||
		proj.Number <= 0 || proj.Number > githubpolicy.MaxProjectNumber {
		return nil, nil, ErrUpstream
	}
	auth, err := s.authorizeProject(ctx, identity, tool, githubpolicy.PermProjectsWrite, proj.Owner.Login, proj.Number)
	if err != nil {
		return nil, nil, err
	}
	if err := credservice.AdmitAgentOperation(ctx, auth); err != nil {
		return nil, nil, err
	}
	return auth, n, nil
}

type gqlNodeLookup struct {
	TypeName  string          `json:"__typename"`
	ID        string          `json:"id"`
	Number    int             `json:"number"`
	Owner     gqlProjectOwner `json:"owner"`
	Title     string          `json:"title"`
	Body      string          `json:"body"`
	ProjectID string          `json:"-"`
	Items     *struct {
		Nodes []*struct {
			Project *struct {
				ID     string          `json:"id"`
				Number int             `json:"number"`
				Owner  gqlProjectOwner `json:"owner"`
			} `json:"project"`
		} `json:"nodes"`
	} `json:"projectV2Items"`
}

// projectAnyCovered reports whether the identity holds any live project
// grant or standing project rule, before Bxtion looks up a node ID it
// was given.
func (s *Service) projectAnyCovered(ctx context.Context, identity credservice.Identity) (bool, error) {
	caps, err := s.auth.Capabilities(ctx, identity)
	if err != nil {
		return false, err
	}
	for _, g := range caps.LiveGrants {
		for _, p := range g.Pairs {
			if p.Permission == githubpolicy.PermProjectsWrite {
				return true, nil
			}
		}
	}
	for _, r := range caps.Standing {
		if r.Permission == githubpolicy.PermProjectsWrite {
			return true, nil
		}
	}
	return false, nil
}

var reProjectDate = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}$`)

// ProjectItemEdit sets or clears one field value of an item, all named by
// node ID, as gh's item-edit sends them (github:projects:write on the
// project the ID names).
func (s *Service) ProjectItemEdit(ctx context.Context, identity credservice.Identity, in api.ProjectItemEditInput) (*api.ProjectV2ItemResult, error) {
	ctx, endOperation := credservice.WithOperation(ctx)
	defer endOperation()
	const tool = "project_item_edit"
	set := 0
	value := map[string]any{}
	if in.Text != nil {
		set++
		if !validProjectText(*in.Text) || *in.Text == "" {
			return nil, ErrInvalidInput
		}
		value["text"] = *in.Text
	}
	if in.Number != nil {
		set++
		value["number"] = *in.Number
	}
	if in.Date != nil {
		set++
		if !reProjectDate.MatchString(*in.Date) {
			return nil, ErrInvalidInput
		}
		value["date"] = *in.Date
	}
	if in.SingleSelectOptionID != nil {
		set++
		if !validNodeID(*in.SingleSelectOptionID) {
			return nil, ErrInvalidInput
		}
		value["singleSelectOptionId"] = *in.SingleSelectOptionID
	}
	if in.IterationID != nil {
		set++
		if !validNodeID(*in.IterationID) {
			return nil, ErrInvalidInput
		}
		value["iterationId"] = *in.IterationID
	}
	if (in.Clear && set != 0) || (!in.Clear && set != 1) || !validNodeID(in.ItemID) || !validNodeID(in.FieldID) {
		return nil, ErrInvalidInput
	}
	auth, node, err := s.authorizeProjectNode(ctx, identity, tool, in.ProjectID, false)
	if err != nil {
		return nil, err
	}
	input := map[string]any{"projectId": node.ProjectID, "itemId": in.ItemID, "fieldId": in.FieldID}
	if in.Clear {
		return s.projectItemMutation(ctx, auth, identity, tool, "clearProjectV2ItemFieldValue", "projectV2Item", input, nil)
	}
	input["value"] = value
	return s.projectItemMutation(ctx, auth, identity, tool, "updateProjectV2ItemFieldValue", "projectV2Item", input, nil)
}

// ProjectDraftEdit updates a draft issue's title or body, keeping what is
// not given, as gh's item-edit does (github:projects:write on the draft
// issue's project).
func (s *Service) ProjectDraftEdit(ctx context.Context, identity credservice.Identity, in api.ProjectDraftEditInput) (*api.ProjectDraftResult, error) {
	ctx, endOperation := credservice.WithOperation(ctx)
	defer endOperation()
	const tool = "project_draft_edit"
	if !strings.HasPrefix(in.DraftID, "DI_") || (in.Title == nil && in.Body == nil) ||
		in.Title != nil && !validProjectText(*in.Title) || in.Body != nil && !validProjectText(*in.Body) {
		return nil, ErrInvalidInput
	}
	auth, node, err := s.authorizeProjectNode(ctx, identity, tool, in.DraftID, true)
	if err != nil {
		return nil, err
	}
	title, body := node.Title, node.Body
	if in.Title != nil {
		title = *in.Title
	}
	if in.Body != nil {
		body = *in.Body
	}
	const query = `mutation GatewayProjectDraftEdit($input: UpdateProjectV2DraftIssueInput!) {
		updateProjectV2DraftIssue(input: $input) { draftIssue { id title body } } }`
	var resp struct {
		Result *struct {
			Draft *api.ProjectDraftResult `json:"draftIssue"`
		} `json:"updateProjectV2DraftIssue"`
	}
	input := map[string]any{"draftIssueId": in.DraftID, "title": title, "body": body}
	if err := s.graphQL(ctx, auth, tool, "", "", query, map[string]any{"input": input}, &resp); err != nil {
		return nil, err
	}
	if resp.Result == nil || resp.Result.Draft == nil || resp.Result.Draft.ID == "" {
		return nil, ErrUpstream
	}
	return resp.Result.Draft, nil
}

// ProjectEdit updates a project's title, description, readme, visibility
// or closed state (github:projects:write). An update that changes nothing
// is sent too, as gh sends it (edit --visibility in lower case).
func (s *Service) ProjectEdit(ctx context.Context, identity credservice.Identity, in api.ProjectEditInput) (*api.Project, error) {
	ctx, endOperation := credservice.WithOperation(ctx)
	defer endOperation()
	const tool = "project_edit"
	for _, s := range []*string{in.Title, in.ShortDescription, in.Readme} {
		if s != nil && (!validProjectText(*s) || *s == "") {
			return nil, ErrInvalidInput
		}
	}
	if in.Title != nil && strings.IndexFunc(*in.Title, unicode.IsControl) >= 0 {
		return nil, ErrInvalidInput
	}
	auth, _, p, err := s.openProject(ctx, identity, tool, githubpolicy.PermProjectsWrite, in.Owner, in.Number)
	if err != nil {
		return nil, err
	}
	input := map[string]any{"projectId": p.ID}
	if in.Title != nil {
		input["title"] = *in.Title
	}
	if in.ShortDescription != nil {
		input["shortDescription"] = *in.ShortDescription
	}
	if in.Readme != nil {
		input["readme"] = *in.Readme
	}
	if in.Public != nil {
		input["public"] = *in.Public
	}
	if in.Closed != nil {
		input["closed"] = *in.Closed
	}
	const query = `mutation GatewayProjectEdit($input: UpdateProjectV2Input!) {
		updateProjectV2(input: $input) { projectV2 { ` + projectBaseSelection + ` } } }`
	var resp struct {
		Result *struct {
			Project *gqlProject `json:"projectV2"`
		} `json:"updateProjectV2"`
	}
	if err := s.graphQL(ctx, auth, tool, "", "", query, map[string]any{"input": input}, &resp); err != nil {
		return nil, err
	}
	if resp.Result == nil {
		return nil, ErrUpstream
	}
	out, err := resp.Result.Project.project(in.Owner, in.Number)
	if err != nil {
		return nil, err
	}
	return &out, nil
}
