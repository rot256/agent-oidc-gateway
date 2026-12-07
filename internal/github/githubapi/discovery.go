package githubapi

type PRListInput struct {
	Repo     string   `json:"repo"`
	State    string   `json:"state,omitempty"`
	Head     string   `json:"head,omitempty"`
	Base     string   `json:"base,omitempty"`
	Author   string   `json:"author,omitempty"`
	Assignee string   `json:"assignee,omitempty"`
	Labels   []string `json:"labels,omitempty"`
	Draft    *bool    `json:"draft,omitempty"`
	Search   string   `json:"search,omitempty"`
	Limit    int      `json:"limit,omitempty"`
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
	Limit     int      `json:"limit,omitempty"`
	Fields    []string `json:"fields,omitempty"`
}

type PRListResult struct {
	PullRequests []PRListItem `json:"pull_requests"`
}

type IssueListResult struct {
	Issues []IssueViewResult `json:"issues"`
}

type PRListItem struct {
	PRViewResult
	Files         []PRFile   `json:"files"`
	Commits       []PRCommit `json:"commits"`
	LatestReviews []Review   `json:"latestReviews"`
}

type PRFile struct {
	Path      string `json:"path"`
	Additions int    `json:"additions"`
	Deletions int    `json:"deletions"`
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
	NameOnly bool   `json:"name_only,omitempty"`
}

type PRDiffResult struct {
	Diff       *string   `json:"diff,omitempty"`
	DiffBase64 []byte    `json:"diff_base64,omitempty"`
	Files      *[]string `json:"files,omitempty"`
}

type CIRunViewInput struct {
	Repo    string `json:"repo"`
	RunID   int64  `json:"run_id"`
	Attempt int    `json:"attempt,omitempty"`
}

type CIRunViewResult struct {
	Run     CIRunItem `json:"run"`
	Attempt int       `json:"attempt"`
	Jobs    []CIJob   `json:"jobs"`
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
	Number     int     `json:"number"`
	Name       string  `json:"name"`
	Status     string  `json:"status"`
	Conclusion *string `json:"conclusion"`
}

type RepoViewInput struct {
	Repo          string `json:"repo"`
	IncludeReadme bool   `json:"include_readme,omitempty"`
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
	Readme           *string `json:"readme,omitempty"`
}

type Ref struct {
	Name string `json:"name"`
}
