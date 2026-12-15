package github

import (
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	api "github.com/rot256/agent-oidc-gateway/internal/github/githubapi"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
)

func (r *viewReader) runDetails(identity credservice.Identity, runPath []string, run ghWorkflowRun, jobs []api.CIJob, includeArtifacts bool) (*api.CIRunDetails, error) {
	out := &api.CIRunDetails{Artifacts: []api.CIArtifact{}, Annotations: []api.CIAnnotation{}}
	for _, pr := range run.PullRequests {
		if validNumber(pr.Number) && pr.Head.Ref == run.HeadBranch &&
			pr.Head.Repo != nil && pr.Head.Repo.ID == r.auth.RepoID &&
			pr.Base.Repo != nil && pr.Base.Repo.ID == r.auth.RepoID {
			out.PullRequest = max(out.PullRequest, pr.Number)
		}
	}
	// Push runs can have an empty pull_requests array even for an open PR.
	if out.PullRequest == 0 && run.HeadBranch != "" {
		out.PullRequest = r.relatedRunPR(identity, run.HeadBranch)
	}
	// A display query may read many check runs. Cap their aggregate page
	// work in addition to the per-collection and combined byte bounds.
	budget := collectionPageSize + maxCollectionPages
	if includeArtifacts {
		artifactPath := slices.Concat(runPath, []string{"artifacts"})
		seenArtifacts := make(map[int64]bool)
		for page := 1; ; page++ {
			var payload struct {
				Artifacts []api.CIArtifact `json:"artifacts"`
			}
			more, err := r.runDetailPage(artifactPath, page, &budget, &payload)
			if err != nil {
				return nil, err
			}
			if payload.Artifacts == nil || len(payload.Artifacts) > collectionPageSize {
				return nil, ErrUpstream
			}
			for _, artifact := range payload.Artifacts {
				if artifact.ID <= 0 || artifact.Name == "" {
					return nil, ErrUpstream
				}
				if !seenArtifacts[artifact.ID] {
					seenArtifacts[artifact.ID] = true
					out.Artifacts = append(out.Artifacts, artifact)
				}
			}
			if err := r.countBytes(payload.Artifacts); err != nil {
				return nil, err
			}
			if !more {
				break
			}
		}
	}
	// Like gh 2.107.0, a job without annotations (404) has none, and a 403
	// (no Checks read access) ends the annotation reads with a note instead
	// of failing the view.
jobs:
	for _, job := range jobs {
		path := append(repositoryPath(r.auth.RepoID), "check-runs", strconv.FormatInt(job.ID, 10), "annotations")
		for page := 1; ; page++ {
			var entries []api.CIAnnotation
			more, err := r.runDetailPage(path, page, &budget, &entries)
			if page == 1 && isGitHubNotFound(err) {
				break
			}
			if page == 1 && isGitHubForbidden(err) {
				out.Annotations, out.AnnotationsForbidden = []api.CIAnnotation{}, true
				break jobs
			}
			if err != nil {
				return nil, err
			}
			if entries == nil || len(entries) > collectionPageSize {
				return nil, ErrUpstream
			}
			for i := range entries {
				entries[i].JobID = job.ID
				if entries[i].Path == "" || entries[i].Level == "" || entries[i].StartLine < 0 {
					return nil, ErrUpstream
				}
			}
			if err := r.countBytes(entries); err != nil {
				return nil, err
			}
			out.Annotations = append(out.Annotations, entries...)
			if !more {
				break
			}
		}
	}
	return out, nil
}

func (r *viewReader) runDetailPage(path []string, page int, budget *int, out any) (bool, error) {
	if *budget == 0 || page > maxCollectionPages {
		return false, errResultLimit
	}
	*budget--
	q := url.Values{"per_page": {strconv.Itoa(collectionPageSize)}, "page": {strconv.Itoa(page)}}
	var more bool
	_, err := r.service.doJSONPage(r.ctx, r.auth, r.tool, r.owner, r.repo, http.MethodGet, path, q, nil, out, &more)
	return more, err
}

// Like gh, show the newest PR for the branch only if its head belongs
// to this repository. Optional display data must never trigger a grant.
func (r *viewReader) relatedRunPR(identity credservice.Identity, branch string) int {
	slug := r.owner + "/" + r.repo
	pr, err := r.service.authorizeRepositoryRead(credservice.WithoutAutoDecide(r.ctx), identity, githubpolicy.PermPullRequestsRead, r.tool, slug, 0)
	if err != nil || pr.auth.RepoID != r.auth.RepoID || pr.auth.SessionID != r.auth.SessionID {
		return 0
	}
	const query = `query PullRequestForRun($owner:String!, $repo:String!, $headRefName:String!) {
		repository(owner:$owner, name:$repo) { databaseId: fullDatabaseId nameWithOwner
			pullRequests(headRefName:$headRefName, first:1, orderBy:{field:CREATED_AT,direction:DESC}) {
				nodes { number headRefName headRepository { databaseId: fullDatabaseId } }
			}
		}
	}`
	var result struct {
		Repository struct {
			DatabaseID    json.Number `json:"databaseId"`
			NameWithOwner string      `json:"nameWithOwner"`
			PullRequests  struct {
				Nodes []struct {
					Number         int    `json:"number"`
					HeadRefName    string `json:"headRefName"`
					HeadRepository struct {
						DatabaseID json.Number `json:"databaseId"`
					} `json:"headRepository"`
				} `json:"nodes"`
			} `json:"pullRequests"`
		} `json:"repository"`
	}
	vars := map[string]any{"owner": r.owner, "repo": r.repo, "headRefName": branch}
	if err := pr.graph(query, vars, &result); err != nil || isAuthEnded(pr.auth) {
		return 0
	}
	repo := result.Repository
	if !repoIDEquals(repo.DatabaseID, r.auth.RepoID) || !strings.EqualFold(repo.NameWithOwner, slug) || len(repo.PullRequests.Nodes) != 1 {
		return 0
	}
	node := repo.PullRequests.Nodes[0]
	if node.HeadRefName != branch || !validNumber(node.Number) || !repoIDEquals(node.HeadRepository.DatabaseID, r.auth.RepoID) {
		return 0
	}
	return node.Number
}
