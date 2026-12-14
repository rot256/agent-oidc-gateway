package github

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	api "github.com/rot256/agent-oidc-gateway/internal/github/githubapi"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
)

// RepoCreateInput are the arguments for repo_create (github:repos:create).
type RepoCreateInput struct {
	Identity credservice.Identity
	api.RepoCreateInput
}

var (
	// errRepoExists: GitHub refused to create the repository because one
	// with that name exists. Nothing was changed.
	errRepoExists = errors.New("github: repository already exists")
	// errRepoOwnerUnsupported: the owner is a user account other than the
	// gateway credential's own. GitHub creates a user's repositories only
	// for the authenticated user (POST /user/repos), so another user's
	// name would create the repository somewhere else.
	errRepoOwnerUnsupported = errors.New("github: repository owner is another user")
	// errOwnerNotFound: GitHub has no account with the owner's name.
	errOwnerNotFound = errors.New("github: repository owner not found")
	// errInternalNeedsOrg: GitHub has internal repositories only in
	// organizations.
	errInternalNeedsOrg = errors.New("github: internal repositories need an organization")
)

// repoCreatePair is the github:repos:create pair a creation needs: the
// repository, its visibility, the template and whether GitHub adds an
// initial commit.
func repoCreatePair(owner, name string, in api.RepoCreateInput) (grants.Pair, error) {
	raw := owner + "/" + name + " " + in.Visibility
	if in.Template != "" {
		raw += " template=" + in.Template
	}
	if in.AddReadme || in.LicenseTemplate != "" || in.GitignoreTemplate != "" {
		raw += " init"
	}
	target, err := githubpolicy.ParseRepoCreateTarget(raw)
	if err != nil {
		return grants.Pair{}, fmt.Errorf("%w: %w", ErrInvalidInput, err)
	}
	return grants.Pair{Permission: githubpolicy.PermReposCreate, Target: target}, nil
}

func validateRepoCreate(in api.RepoCreateInput) (owner, name string, err error) {
	owner, name, err = ValidateRepo(in.Repo)
	if err != nil {
		return "", "", err
	}
	invalid := func(why string) error { return fmt.Errorf("%w: %s", ErrInvalidInput, why) }
	switch {
	case !githubpolicy.ValidRepoName(name):
		return "", "", invalid("GitHub would rename this repository")
	case in.Visibility != githubpolicy.VisibilityPublic && in.Visibility != githubpolicy.VisibilityPrivate && in.Visibility != githubpolicy.VisibilityInternal:
		return "", "", invalid("visibility must be public, private or internal")
	case in.HashAlgorithm != "" && in.HashAlgorithm != "sha1" && in.HashAlgorithm != "sha256":
		return "", "", invalid("hash algorithm must be sha1 or sha256")
	case in.Template == "" && in.IncludeAllBranches:
		return "", "", invalid("include_all_branches needs a template")
	case in.Template != "" && (in.AddReadme || in.LicenseTemplate != "" || in.GitignoreTemplate != "" ||
		in.Team != "" || in.HashAlgorithm != "" || in.Visibility == githubpolicy.VisibilityInternal):
		return "", "", invalid("a template excludes a README, license, .gitignore, team, hash algorithm and internal visibility")
	}
	if in.Template != "" {
		if _, _, err := ValidateRepo(in.Template); err != nil {
			return "", "", err
		}
	}
	return owner, name, nil
}

type ghAccount struct {
	Login string `json:"login"`
	Type  string `json:"type"`
}

type ghCreatedRepo struct {
	ID         int64  `json:"id"`
	Name       string `json:"name"`
	FullName   string `json:"full_name"`
	Private    bool   `json:"private"`
	Visibility string `json:"visibility"`
	HTMLURL    string `json:"html_url"`
	Owner      struct {
		Login string `json:"login"`
	} `json:"owner"`
}

// createRepoBody is gh 2.107.0's REST payload for POST /user/repos and
// POST /orgs/{org}/repos (pkg/cmd/repo/create/http.go
// createRepositoryInputV3), in its field order.
type createRepoBody struct {
	Name              string `json:"name"`
	HomepageURL       string `json:"homepage,omitempty"`
	Description       string `json:"description,omitempty"`
	HashAlgorithm     string `json:"hash_algorithm,omitempty"`
	IsPrivate         bool   `json:"private"`
	Visibility        string `json:"visibility,omitempty"`
	TeamID            uint64 `json:"team_id,omitzero"`
	HasIssuesEnabled  bool   `json:"has_issues"`
	HasWikiEnabled    bool   `json:"has_wiki"`
	GitIgnoreTemplate string `json:"gitignore_template,omitempty"`
	LicenseTemplate   string `json:"license_template,omitempty"`
	InitReadme        bool   `json:"auto_init,omitzero"`
}

// generateRepoBody is the payload for POST /repos/{template}/generate
// (https://docs.github.com/en/rest/repos/repos#create-a-repository-using-a-template).
type generateRepoBody struct {
	Owner              string `json:"owner"`
	Name               string `json:"name"`
	Description        string `json:"description,omitempty"`
	IncludeAllBranches bool   `json:"include_all_branches"`
	Private            bool   `json:"private"`
}

// RepoCreate creates one new repository (requires github:repos:create for
// exactly this repository, visibility, template and initial commit, plus
// github:contents:read on a template). It only adds: GitHub refuses a name
// that exists (repo_exists) and nothing is changed. A grant is spent by the
// creation; standing access is not. The new repository carries no access
// for the agent: reading or pushing it needs grants as for any repository.
func (s *Service) RepoCreate(ctx context.Context, in RepoCreateInput) (*api.RepoCreateResult, error) {
	ctx, endOperation := credservice.WithOperation(ctx)
	defer endOperation()
	if err := s.checkReady(); err != nil {
		return nil, err
	}
	const tool = "repo_create"
	owner, name, err := validateRepoCreate(in.RepoCreateInput)
	if err != nil {
		return nil, err
	}
	pair, err := repoCreatePair(owner, name, in.RepoCreateInput)
	if err != nil {
		return nil, err
	}
	auth, err := s.authorizePair(ctx, in.Identity, tool, pair)
	if err != nil {
		return nil, err
	}
	auths := []*credservice.AuthorizationResult{auth}
	var templateAuth *credservice.AuthorizationResult
	if in.Template != "" {
		tOwner, tRepo, _ := ValidateRepo(in.Template)
		templateAuth, err = s.authorizePair(ctx, in.Identity, tool, grants.Pair{
			Permission: githubpolicy.PermContentsRead,
			Target:     grants.Target{Kind: grants.TargetRepo, Owner: tOwner, Repo: tRepo},
		})
		if err != nil {
			return nil, err
		}
		auths = append(auths, templateAuth)
	}
	if err := credservice.AdmitAgentOperation(ctx, auths...); err != nil {
		return nil, err
	}

	var created ghCreatedRepo
	if templateAuth != nil {
		err = s.doCreate(ctx, auth, tool, owner, name, append(repositoryPath(templateAuth.RepoID), "generate"), generateRepoBody{
			Owner: owner, Name: name, Description: in.Description,
			IncludeAllBranches: in.IncludeAllBranches, Private: in.Visibility == githubpolicy.VisibilityPrivate,
		}, &created)
	} else {
		err = s.createFromScratch(ctx, auth, tool, owner, name, in.RepoCreateInput, &created)
	}
	if err != nil {
		return nil, err
	}
	if created.ID <= 0 || created.HTMLURL == "" || created.Owner.Login == "" ||
		!strings.EqualFold(created.FullName, owner+"/"+name) || !strings.EqualFold(created.Owner.Login+"/"+created.Name, created.FullName) {
		return nil, fmt.Errorf("%w: unexpected created repository", ErrUpstream)
	}
	// gh 2.107.0 applies these after cloning a template
	// (pkg/cmd/repo/create/http.go updateRepository). The repository
	// exists either way, so the grant is spent whether this succeeds.
	var updateErr error
	if templateAuth != nil && (in.DisableIssues || in.DisableWiki || in.Homepage != "") {
		update := struct {
			HasIssues bool   `json:"has_issues"`
			HasWiki   bool   `json:"has_wiki"`
			Homepage  string `json:"homepage,omitempty"`
		}{HasIssues: !in.DisableIssues, HasWiki: !in.DisableWiki, Homepage: in.Homepage}
		_, updateErr = s.doJSON(ctx, auth, tool, owner, name, http.MethodPatch, repositoryPath(created.ID), nil, update, nil)
	}
	auth.SpendGrant(ctx)
	visibility := created.Visibility
	if visibility == "" {
		visibility = githubpolicy.VisibilityPublic
		if created.Private {
			visibility = githubpolicy.VisibilityPrivate
		}
	}
	// Owner, name, visibility and ID are GitHub's answer; the caller's
	// description and other free text stay out of the log.
	s.logInfo(auth.Client, "github_repo_created",
		"session", auth.SessionID,
		"grant", auth.GrantID,
		"approver", auth.Approver,
		"owner", created.Owner.Login,
		"repo", created.Name,
		"visibility", visibility,
		"repo_id", created.ID,
	)
	if updateErr != nil {
		return nil, updateErr
	}
	return &api.RepoCreateResult{ID: created.ID, Owner: created.Owner.Login, Name: created.Name, HTMLURL: created.HTMLURL}, nil
}

// createFromScratch creates a repository with POST /orgs/{org}/repos for an
// organization and POST /user/repos for the gateway credential's own
// account, as gh 2.107.0 does with REST.
func (s *Service) createFromScratch(ctx context.Context, auth *credservice.AuthorizationResult, tool, owner, name string, in api.RepoCreateInput, out *ghCreatedRepo) error {
	var account ghAccount
	if _, err := s.doJSON(ctx, auth, tool, owner, name, http.MethodGet, []string{"users", owner}, nil, nil, &account); err != nil {
		if isGitHubStatus(err, http.StatusNotFound) {
			return errOwnerNotFound
		}
		return err
	}
	isOrg := account.Type == "Organization"
	body := createRepoBody{
		Name:              name,
		HomepageURL:       in.Homepage,
		Description:       in.Description,
		HashAlgorithm:     in.HashAlgorithm,
		IsPrivate:         in.Visibility == githubpolicy.VisibilityPrivate,
		HasIssuesEnabled:  !in.DisableIssues,
		HasWikiEnabled:    !in.DisableWiki,
		GitIgnoreTemplate: in.GitignoreTemplate,
		LicenseTemplate:   in.LicenseTemplate,
		InitReadme:        in.AddReadme,
	}
	if in.Team != "" {
		var team struct {
			ID uint64 `json:"id"`
		}
		if _, err := s.doJSON(ctx, auth, tool, owner, name, http.MethodGet, []string{"orgs", owner, "teams", in.Team}, nil, nil, &team); err != nil {
			return err
		}
		if team.ID == 0 {
			return fmt.Errorf("%w: team without ID", ErrUpstream)
		}
		body.TeamID = team.ID
	}
	if in.Visibility == githubpolicy.VisibilityInternal && !isOrg {
		return errInternalNeedsOrg
	}
	path := []string{"user", "repos"}
	if isOrg {
		path = []string{"orgs", owner, "repos"}
		body.Visibility = in.Visibility
	} else {
		var viewer ghAccount
		if _, err := s.doJSON(ctx, auth, tool, owner, name, http.MethodGet, []string{"user"}, nil, nil, &viewer); err != nil {
			return err
		}
		if viewer.Login == "" || !strings.EqualFold(viewer.Login, owner) {
			return errRepoOwnerUnsupported
		}
	}
	return s.doCreate(ctx, auth, tool, owner, name, path, body, out)
}

// doCreate posts a creation request. GitHub answers 422 when the name is
// taken (and for other invalid input); a lookup of the name tells the two
// apart without reading GitHub's message.
func (s *Service) doCreate(ctx context.Context, auth *credservice.AuthorizationResult, tool, owner, name string, path []string, body any, out *ghCreatedRepo) error {
	_, err := s.doJSON(ctx, auth, tool, owner, name, http.MethodPost, path, nil, body, out)
	if err == nil || !isGitHubStatus(err, http.StatusUnprocessableEntity) {
		return err
	}
	var existing ghRepo
	if _, lookupErr := s.doJSON(ctx, auth, tool, owner, name, http.MethodGet, []string{"repos", owner, name}, nil, nil, &existing); lookupErr == nil && existing.ID > 0 {
		return errRepoExists
	}
	return err
}
