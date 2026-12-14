package github

import (
	"fmt"
	"net/url"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/ghproxy/policy"
	"github.com/rot256/agent-oidc-gateway/internal/ghproxy/wire"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/strictjson"
)

type scopedReleaseAsset struct {
	NodeID        string     `json:"node_id"`
	Name          string     `json:"name"`
	Label         string     `json:"label"`
	Size          int64      `json:"size"`
	State         string     `json:"state"`
	ContentType   string     `json:"content_type"`
	Digest        *string    `json:"digest"`
	DownloadCount int        `json:"download_count"`
	CreatedAt     *time.Time `json:"created_at"`
	UpdatedAt     *time.Time `json:"updated_at"`
}

func projectScopedRelease(body []byte, plan policy.REST, repoID int64) ([]byte, error) {
	var release struct {
		ID         int64                `json:"id"`
		NodeID     string               `json:"node_id"`
		Tag        string               `json:"tag_name"`
		Name       string               `json:"name"`
		Body       string               `json:"body"`
		Draft      bool                 `json:"draft"`
		Prerelease bool                 `json:"prerelease"`
		Immutable  bool                 `json:"immutable"`
		Target     string               `json:"target_commitish"`
		CreatedAt  *time.Time           `json:"created_at"`
		Published  *time.Time           `json:"published_at"`
		HTMLURL    string               `json:"html_url"`
		APIURL     string               `json:"url,omitempty"`
		Assets     []scopedReleaseAsset `json:"assets"`
		Author     struct {
			NodeID string `json:"node_id"`
			Login  string `json:"login"`
		} `json:"author"`
	}
	if strictjson.Unmarshal(body, &release) != nil || release.ID <= 0 || release.CreatedAt == nil ||
		(!release.Draft && release.Published == nil) ||
		plan.ID > 0 && release.ID != plan.ID ||
		len(plan.Suffix) == 3 && release.Tag != plan.Suffix[2] ||
		githubpolicy.ValidateUTF8TagName(release.Tag) != nil {
		return nil, policy.ErrUpstreamResponse
	}
	slug := plan.Grant.Target.String()
	if !matchesScopedResourceURL(release.APIURL, slug, repoID, fmt.Sprintf("/releases/%d", release.ID)) {
		return nil, policy.ErrRepositoryChanged
	}
	release.APIURL = ""
	// Only the canonical page URL is synthesized. Signed URLs and upload
	// and download endpoints have separate transfer policy.
	link := url.URL{Scheme: "https", Host: wire.GitHost, Path: "/" + slug + "/releases/tag/" + release.Tag}
	release.HTMLURL = link.String()
	return strictjson.Marshal(release)
}
