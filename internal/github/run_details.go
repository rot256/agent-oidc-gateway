package github

import (
	"net/http"
	"net/url"
	"slices"
	"strconv"

	api "github.com/rot256/agent-oidc-gateway/internal/github/githubapi"
)

func (r *viewReader) runDetails(runPath []string, run ghWorkflowRun, jobs []api.CIJob, includeArtifacts bool) (*api.CIRunDetails, error) {
	out := &api.CIRunDetails{Artifacts: []api.CIArtifact{}, Annotations: []api.CIAnnotation{}}
	for _, pr := range run.PullRequests {
		if validNumber(pr.Number) && pr.Head.Ref == run.HeadBranch &&
			pr.Head.Repo != nil && pr.Head.Repo.ID == r.auth.RepoID &&
			pr.Base.Repo != nil && pr.Base.Repo.ID == r.auth.RepoID {
			out.PullRequest = max(out.PullRequest, pr.Number)
		}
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
			if page == 1 && isGitHubStatus(err, http.StatusForbidden) {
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
