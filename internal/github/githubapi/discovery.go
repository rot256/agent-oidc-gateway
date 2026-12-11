package githubapi

import (
	"encoding/json"
	jsonv2 "encoding/json/v2"

	"github.com/rot256/agent-oidc-gateway/internal/strictjson"
)

type PRListInput struct {
	Repo     string   `json:"repo"`
	State    string   `json:"state,omitempty"`
	Head     string   `json:"head,omitempty"`
	Base     string   `json:"base,omitempty"`
	Author   string   `json:"author,omitempty"`
	Assignee string   `json:"assignee,omitempty"`
	Labels   []string `json:"labels,omitempty"`
	Draft    *bool    `json:"draft,omitzero"`
	Search   string   `json:"search,omitempty"`
	Limit    int      `json:"limit,omitzero"`
	Fields   []string `json:"fields,omitempty"`
}

type IssueListInput struct {
	Repo      string   `json:"repo"`
	State     string   `json:"state,omitempty"`
	Author    string   `json:"author,omitempty"`
	Assignee  string   `json:"assignee,omitempty"`
	Labels    []string `json:"labels,omitempty"`
	Milestone string   `json:"milestone,omitempty"`
	Mention   string   `json:"mention,omitempty"`
	Search    string   `json:"search,omitempty"`
	Limit     int      `json:"limit,omitzero"`
	Fields    []string `json:"fields,omitempty"`
}

type PRListResult struct {
	PullRequests []PRListItem `json:"pull_requests"`
	TotalCount   int          `json:"total_count,omitzero"`
	Fields       []string     `json:"-"`
}

func (r PRListResult) MarshalJSON() ([]byte, error) {
	rows, err := projectListRows(r.PullRequests, r.Fields)
	if err != nil {
		return nil, err
	}
	return strictjson.Marshal(struct {
		PullRequests []map[string]json.RawMessage `json:"pull_requests"`
		TotalCount   int                          `json:"total_count,omitzero"`
	}{rows, r.TotalCount}, jsonv2.Deterministic(true))
}

type IssueListResult struct {
	Issues     []IssueViewResult `json:"issues"`
	TotalCount int               `json:"total_count,omitzero"`
	Fields     []string          `json:"-"`
}

func (r IssueListResult) MarshalJSON() ([]byte, error) {
	rows, err := projectListRows(r.Issues, r.Fields)
	if err != nil {
		return nil, err
	}
	return strictjson.Marshal(struct {
		Issues     []map[string]json.RawMessage `json:"issues"`
		TotalCount int                          `json:"total_count,omitzero"`
	}{rows, r.TotalCount}, jsonv2.Deterministic(true))
}

// Keep list projections on the same field types as their numbered views.
func projectListRows[T any](items []T, fields []string) ([]map[string]json.RawMessage, error) {
	out := make([]map[string]json.RawMessage, 0, len(items))
	for _, item := range items {
		body, err := strictjson.Marshal(item)
		if err != nil {
			return nil, err
		}
		var values map[string]json.RawMessage
		if err := strictjson.Unmarshal(body, &values); err != nil {
			return nil, err
		}
		if len(fields) != 0 {
			row := make(map[string]json.RawMessage, len(fields))
			for _, name := range fields {
				row[name] = values[name]
			}
			values = row
		}
		out = append(out, values)
	}
	return out, nil
}

type PRListItem struct {
	PRViewResult
	Files         []PRFile   `json:"files"`
	Commits       []PRCommit `json:"commits"`
	LatestReviews []Review   `json:"latestReviews"`
}

type PRFile struct {
	Path       string `json:"path"`
	Additions  int    `json:"additions"`
	Deletions  int    `json:"deletions"`
	ChangeType string `json:"changeType,omitzero"`
}

type PRCommit struct {
	OID             string         `json:"oid"`
	Authors         []CommitAuthor `json:"authors"`
	MessageHeadline string         `json:"messageHeadline"`
	MessageBody     string         `json:"messageBody"`
	CommittedDate   string         `json:"committedDate"`
	AuthoredDate    string         `json:"authoredDate"`
}

type CommitAuthor struct {
	Name  string `json:"name"`
	Email string `json:"email"`
	User  *Actor `json:"user"`
}

type PRDiffInput struct {
	Repo     string `json:"repo"`
	Number   int    `json:"number"`
	NameOnly bool   `json:"name_only,omitzero"`
}

type PRDiffResult struct {
	Diff       *string   `json:"diff,omitzero"`
	DiffBase64 []byte    `json:"diff_base64,omitempty"`
	Files      *[]string `json:"files,omitzero"`
}

type CIRunViewInput struct {
	Repo             string `json:"repo"`
	RunID            int64  `json:"run_id,omitzero"`
	JobID            int64  `json:"job_id,omitzero"`
	Attempt          int    `json:"attempt,omitzero"`
	MetadataOnly     bool   `json:"metadata_only,omitzero"`
	IncludeDetails   bool   `json:"include_details,omitzero"`
	ExcludeArtifacts bool   `json:"exclude_artifacts,omitzero"`
}

type CIRunViewResult struct {
	Run     CIRunItem     `json:"run"`
	Attempt int           `json:"attempt"`
	Jobs    []CIJob       `json:"jobs,omitzero"`
	Details *CIRunDetails `json:"details,omitzero"`
}

type CIRunDetails struct {
	PullRequest int            `json:"pull_request,omitzero"`
	Artifacts   []CIArtifact   `json:"artifacts"`
	Annotations []CIAnnotation `json:"annotations"`
	// AnnotationsForbidden: GitHub refused the gateway's credential the
	// check-run annotations (they need Checks read access, which a
	// fine-grained personal access token cannot have). Annotations is then
	// empty, and gw prints gh's note for this case.
	AnnotationsForbidden bool `json:"annotations_forbidden,omitzero"`
}

type CIArtifact struct {
	ID      int64  `json:"id"`
	Name    string `json:"name"`
	Expired bool   `json:"expired"`
}

type CIAnnotation struct {
	JobID     int64  `json:"job_id"`
	Path      string `json:"path"`
	StartLine int    `json:"start_line"`
	Level     string `json:"annotation_level"`
	Message   string `json:"message"`
}

type CIJob struct {
	ID          int64    `json:"id"`
	Name        string   `json:"name"`
	Status      string   `json:"status"`
	Conclusion  *string  `json:"conclusion"`
	HTMLURL     string   `json:"html_url"`
	StartedAt   *string  `json:"started_at"`
	CompletedAt *string  `json:"completed_at"`
	Steps       []CIStep `json:"steps"`
}

type CIStep struct {
	Number      int     `json:"number"`
	Name        string  `json:"name"`
	Status      string  `json:"status"`
	Conclusion  *string `json:"conclusion"`
	StartedAt   *string `json:"started_at,omitzero"`
	CompletedAt *string `json:"completed_at,omitzero"`
}

type RepoViewInput struct {
	Repo          string `json:"repo"`
	IncludeReadme bool   `json:"include_readme,omitzero"`
	Branch        string `json:"branch,omitempty"`
}

type RepoViewResult struct {
	ID               string  `json:"id"`
	Name             string  `json:"name"`
	NameWithOwner    string  `json:"nameWithOwner"`
	Description      *string `json:"description"`
	Owner            Actor   `json:"owner"`
	URL              string  `json:"url"`
	SSHURL           string  `json:"sshUrl"`
	HomepageURL      *string `json:"homepageUrl"`
	IsPrivate        bool    `json:"isPrivate"`
	IsArchived       bool    `json:"isArchived"`
	IsFork           bool    `json:"isFork"`
	IsEmpty          bool    `json:"isEmpty"`
	Visibility       string  `json:"visibility"`
	DefaultBranchRef *Ref    `json:"defaultBranchRef"`
	StargazerCount   int     `json:"stargazerCount"`
	ForkCount        int     `json:"forkCount"`
	Readme           *string `json:"readme,omitzero"`
}

type Ref struct {
	Name string `json:"name"`
}
