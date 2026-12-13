package github

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	api "github.com/rot256/agent-oidc-gateway/internal/github/githubapi"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
)

func (s *Service) authorizeRepositoryRead(ctx context.Context, identity credservice.Identity, perm, tool, repo string, number int) (*viewReader, error) {
	if err := s.checkReady(); err != nil {
		return nil, err
	}
	owner, name, err := ValidateRepo(repo)
	if err != nil {
		return nil, err
	}
	target := grants.Target{Kind: grants.TargetRepo, Owner: owner, Repo: name}
	auth, err := s.authorizePair(ctx, identity, tool, grants.Pair{Permission: perm, Target: target})
	if err != nil {
		return nil, err
	}
	return &viewReader{service: s, ctx: ctx, auth: auth, tool: tool, owner: owner, repo: name, number: number, item: "pullRequest"}, nil
}

func (s *Service) PRDiff(ctx context.Context, identity credservice.Identity, in api.PRDiffInput) (*api.PRDiffResult, error) {
	ctx, endOperation := credservice.WithOperation(ctx)
	defer endOperation()
	if !validNumber(in.Number) {
		return nil, ErrInvalidInput
	}
	r, err := s.authorizeRepositoryRead(ctx, identity, githubpolicy.PermPullRequestsRead, "pr_diff", in.Repo, in.Number)
	if err != nil {
		return nil, err
	}
	if err := credservice.AdmitAgentOperation(ctx, r.auth); err != nil {
		return nil, err
	}
	if in.NameOnly {
		type diffFiles struct {
			ID           string                      `json:"id"`
			Number       int                         `json:"number"`
			HeadRefOID   string                      `json:"headRefOid"`
			BaseRefOID   string                      `json:"baseRefOid"`
			ChangedFiles *int                        `json:"changedFiles"`
			Files        graphConnection[api.PRFile] `json:"filesPage"`
		}
		first, err := viewGraph[diffFiles](r, "id number headRefOid baseRefOid changedFiles "+connectionSelection("filesPage", fileSelection, ""), "")
		if err != nil {
			return nil, err
		}
		if first.ID == "" || first.Number != in.Number || ValidateSHA(first.HeadRefOID) != nil || ValidateSHA(first.BaseRefOID) != nil {
			return nil, ErrUpstream
		}
		if err := validateFileCount(first.ChangedFiles, first.Files.Total); err != nil {
			return nil, err
		}
		r.itemID = first.ID
		files, err := itemRevisionPages(r, first.Files, fileSelection, fileKey, first.HeadRefOID, first.BaseRefOID)
		if err != nil {
			return nil, err
		}
		paths := make([]string, 0, len(files))
		for _, file := range files {
			paths = append(paths, file.Path)
		}
		return &api.PRDiffResult{Files: &paths}, nil
	}

	var raw rawAPIResponse
	status, err := s.doAPI(ctx, r.auth, r.tool, http.MethodGet,
		append(repositoryPath(r.auth.RepoID), "pulls", strconv.Itoa(in.Number)), nil, nil, &raw, nil,
		"application/vnd.github.diff", api.MaxResultBytes, nil)
	if status == http.StatusNotAcceptable || status == http.StatusPartialContent {
		return nil, errResultLimit
	}
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, ErrUpstream
	}
	diff := string(raw)
	if !utf8.ValidString(diff) {
		return &api.PRDiffResult{DiffBase64: []byte(diff)}, nil
	}
	return &api.PRDiffResult{Diff: &diff}, nil
}

func validateFileCount(changedFiles, total *int) error {
	if changedFiles == nil || *changedFiles < 0 {
		return ErrUpstream
	}
	if *changedFiles > collectionPageSize*maxCollectionPages {
		return errResultLimit
	}
	if total == nil || *changedFiles != *total {
		return ErrUpstream
	}
	return nil
}

func (s *Service) RepoView(ctx context.Context, identity credservice.Identity, in api.RepoViewInput) (*api.RepoViewResult, error) {
	ctx, endOperation := credservice.WithOperation(ctx)
	defer endOperation()
	if in.Branch != "" {
		if _, _, err := ValidateRepo(in.Repo); err != nil {
			return nil, err
		}
		if !in.IncludeReadme {
			return nil, ErrInvalidInput
		}
		if err := ValidateBranch(in.Branch); err != nil {
			return nil, err
		}
	}
	r, err := s.authorizeRepositoryRead(ctx, identity, githubpolicy.PermContentsRead, "repo_view", in.Repo, 0)
	if err != nil {
		return nil, err
	}
	if err := credservice.AdmitAgentOperation(ctx, r.auth); err != nil {
		return nil, err
	}
	const query = `query GatewayRepoView($owner:String!, $repo:String!) {
		repository(owner:$owner,name:$repo) { databaseId:fullDatabaseId id name nameWithOwner
			description owner { id login } url sshUrl homepageUrl isPrivate isArchived isFork isEmpty
			visibility defaultBranchRef { name } stargazerCount forkCount } }`
	var response struct {
		Repository *struct {
			api.RepoViewResult
			DatabaseID json.Number `json:"databaseId"`
			Private    *bool       `json:"isPrivate"`
			Archived   *bool       `json:"isArchived"`
			Fork       *bool       `json:"isFork"`
			Empty      *bool       `json:"isEmpty"`
			Stars      *int        `json:"stargazerCount"`
			Forks      *int        `json:"forkCount"`
		} `json:"repository"`
	}
	vars := map[string]any{"owner": r.owner, "repo": r.repo}
	if err := s.graphQL(ctx, r.auth, r.tool, r.owner, r.repo, query, vars, &response); err != nil {
		return nil, err
	}
	repository := response.Repository
	if repository == nil || !repoIDEquals(repository.DatabaseID, r.auth.RepoID) ||
		!strings.EqualFold(repository.NameWithOwner, in.Repo) {
		return nil, credservice.ErrRepositoryIdentity
	}
	if repository.ID == "" || repository.Name == "" || repository.Owner.Login == "" ||
		repository.URL == "" || repository.SSHURL == "" || repository.Visibility == "" ||
		repository.Private == nil || repository.Archived == nil || repository.Fork == nil || repository.Empty == nil ||
		repository.Stars == nil || *repository.Stars < 0 || repository.Forks == nil || *repository.Forks < 0 ||
		repository.DefaultBranchRef != nil && repository.DefaultBranchRef.Name == "" {
		return nil, ErrUpstream
	}
	out := &repository.RepoViewResult
	out.IsPrivate, out.IsArchived, out.IsFork, out.IsEmpty = *repository.Private, *repository.Archived, *repository.Fork, *repository.Empty
	out.StargazerCount, out.ForkCount = *repository.Stars, *repository.Forks
	if !in.IncludeReadme {
		return out, nil
	}
	q := url.Values{}
	if in.Branch != "" {
		q.Set("ref", in.Branch)
	}
	var raw rawAPIResponse
	status, err := s.doAPI(ctx, r.auth, r.tool, http.MethodGet, append(repositoryPath(r.auth.RepoID), "readme"), q,
		nil, &raw, nil, "application/vnd.github.raw+json", api.MaxResultBytes, nil)
	if isGitHubNotFound(err) {
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK || !utf8.Valid(raw) {
		return nil, ErrUpstream
	}
	readme := string(raw)
	out.Readme = &readme
	return out, nil
}
