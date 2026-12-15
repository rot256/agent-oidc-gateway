package githubapi

import "encoding/json"

// ItemView carries the complete collections needed to render issue and PR
// views. Comments is null when not requested and an empty array when loaded
// and empty. The count is available regardless.
type ItemView struct {
	ID                string                 `json:"id"`
	Number            int                    `json:"number"`
	Title             string                 `json:"title"`
	Body              string                 `json:"body"`
	State             string                 `json:"state"`
	Closed            bool                   `json:"closed"`
	URL               string                 `json:"url"`
	Author            *Actor                 `json:"author"`
	AuthorAssociation string                 `json:"authorAssociation"`
	Assignees         []Actor                `json:"assignees"`
	Labels            []Label                `json:"labels"`
	Milestone         *Milestone             `json:"milestone"`
	ProjectItems      []ProjectItem          `json:"projectItems"`
	CreatedAt         string                 `json:"createdAt"`
	UpdatedAt         string                 `json:"updatedAt"`
	ClosedAt          *string                `json:"closedAt"`
	ReactionGroups    []ReactionGroup        `json:"reactionGroups"`
	CommentsCount     int                    `json:"commentsCount"`
	Comments          *[]ConversationComment `json:"comments"`
}

// CommentsSlice returns the loaded comments slice, or nil when comments were
// not requested.
func (v ItemView) CommentsSlice() []ConversationComment {
	if v.Comments == nil {
		return nil
	}
	return *v.Comments
}

type IssueViewResult struct {
	ItemView
	StateReason *string `json:"stateReason"`
	// Issue relationships shown by `gh issue view`: GitHub returns the first
	// 100 sub-issues and 50 blocked-by and blocking issues, as gh requests,
	// and Bxtion keeps only those in repositories the agent may read
	// issues in. They are omitted when empty (null or []), so the wire
	// format stays the same for issues without relationships and older
	// peers ignore them otherwise.
	IssueType        *IssueType       `json:"issueType,omitzero"`
	Parent           *LinkedIssue     `json:"parent,omitzero"`
	SubIssues        []LinkedIssue    `json:"subIssues,omitempty"`
	SubIssuesSummary SubIssuesSummary `json:"subIssuesSummary,omitzero"`
	BlockedBy        []LinkedIssue    `json:"blockedBy,omitempty"`
	Blocking         []LinkedIssue    `json:"blocking,omitempty"`
}

type IssueType struct {
	Name string `json:"name"`
}

type LinkedIssue struct {
	Number     int `json:"number"`
	Repository struct {
		NameWithOwner string `json:"nameWithOwner"`
	} `json:"repository"`
}

type SubIssuesSummary struct {
	Total     int `json:"total"`
	Completed int `json:"completed"`
}

type PRViewResult struct {
	ItemView
	Additions            int               `json:"additions"`
	Deletions            int               `json:"deletions"`
	ChangedFiles         int               `json:"changedFiles"`
	IsDraft              bool              `json:"isDraft"`
	Merged               bool              `json:"merged"`
	MergedAt             *string           `json:"mergedAt"`
	MergedBy             *Actor            `json:"mergedBy"`
	BaseRefName          string            `json:"baseRefName"`
	BaseRefOID           string            `json:"baseRefOid"`
	HeadRefName          string            `json:"headRefName"`
	HeadRefOID           string            `json:"headRefOid"`
	HeadRepository       *Repository       `json:"headRepository"`
	HeadRepositoryOwner  *Actor            `json:"headRepositoryOwner"`
	IsCrossRepository    bool              `json:"isCrossRepository"`
	MaintainerCanModify  bool              `json:"maintainerCanModify"`
	Mergeable            string            `json:"mergeable"`
	MergeStateStatus     string            `json:"mergeStateStatus"`
	ReviewDecision       *string           `json:"reviewDecision"`
	MergeCommit          *Commit           `json:"mergeCommit"`
	PotentialMergeCommit *Commit           `json:"potentialMergeCommit"`
	AutoMergeRequest     *AutoMergeRequest `json:"autoMergeRequest"`
	Reviews              []Review          `json:"reviews"`
	ReviewRequests       []ReviewRequest   `json:"reviewRequests"`
	ReviewComments       []ReviewComment   `json:"reviewComments"`
	StatusCheckRollup    []CheckContext    `json:"statusCheckRollup"`
}

type Actor struct {
	Type  string  `json:"__typename,omitempty"`
	ID    *string `json:"id,omitzero"`
	Login string  `json:"login"`
	Name  *string `json:"name,omitzero"`
	// DatabaseID is selected for assignees only, which gh exports with
	// their numeric user ID.
	DatabaseID *int64 `json:"databaseId,omitzero"`
}

type Label struct {
	ID          string  `json:"id"`
	Name        string  `json:"name"`
	Description *string `json:"description"`
	Color       string  `json:"color"`
}

type Milestone struct {
	Number      int     `json:"number"`
	Title       string  `json:"title"`
	Description *string `json:"description"`
	DueOn       *string `json:"dueOn"`
}

type Repository struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	NameWithOwner string `json:"nameWithOwner,omitzero"`
}

type ProjectItem struct {
	ID      string `json:"id"`
	Project struct {
		ID     string `json:"id"`
		Title  string `json:"title"`
		Number int    `json:"number"`
		Owner  struct {
			Login string `json:"login"`
		} `json:"owner"`
	} `json:"project"`
	Status *struct {
		OptionID string `json:"optionId"`
		Name     string `json:"name"`
	} `json:"status"`
}

type ReactionGroup struct {
	Content string `json:"content"`
	Users   struct {
		TotalCount int `json:"totalCount"`
	} `json:"users"`
}

type ConversationComment struct {
	ID                  string          `json:"id"`
	Author              *Actor          `json:"author"`
	AuthorAssociation   string          `json:"authorAssociation"`
	Body                string          `json:"body"`
	CreatedAt           string          `json:"createdAt"`
	IncludesCreatedEdit bool            `json:"includesCreatedEdit"`
	IsMinimized         bool            `json:"isMinimized"`
	MinimizedReason     *string         `json:"minimizedReason"`
	ReactionGroups      []ReactionGroup `json:"reactionGroups"`
	URL                 string          `json:"url"`
	ViewerDidAuthor     bool            `json:"viewerDidAuthor"`
}

type Review struct {
	ID                string          `json:"id"`
	DatabaseID        *json.Number    `json:"databaseId"`
	Author            *Actor          `json:"author"`
	AuthorAssociation string          `json:"authorAssociation"`
	SubmittedAt       *string         `json:"submittedAt"`
	Body              string          `json:"body"`
	State             string          `json:"state"`
	Commit            *Commit         `json:"commit"`
	ReactionGroups    []ReactionGroup `json:"reactionGroups"`
}

type ReviewRequest struct {
	RequestedReviewer *Reviewer `json:"requestedReviewer"`
}

type Reviewer struct {
	Type         string  `json:"__typename"`
	Login        string  `json:"login,omitempty"`
	Name         *string `json:"name,omitzero"`
	Slug         string  `json:"slug,omitempty"`
	Organization *struct {
		Login string `json:"login"`
	} `json:"organization,omitzero"`
}

// RESTActor preserves GitHub's numeric REST user ID, which is not the
// GraphQL node ID in Actor.
type RESTActor struct {
	ID     int64  `json:"id"`
	NodeID string `json:"node_id"`
	Login  string `json:"login"`
	Type   string `json:"type"`
}

type ReviewComment struct {
	ID                int64      `json:"id"`
	NodeID            string     `json:"node_id"`
	ReviewID          *int64     `json:"pull_request_review_id"`
	InReplyToID       *int64     `json:"in_reply_to_id"`
	User              *RESTActor `json:"user"`
	AuthorAssociation string     `json:"author_association"`
	Body              string     `json:"body"`
	CreatedAt         string     `json:"created_at"`
	UpdatedAt         string     `json:"updated_at"`
	HTMLURL           string     `json:"html_url"`
	Path              string     `json:"path"`
	DiffHunk          string     `json:"diff_hunk"`
	Line              *int       `json:"line"`
	OriginalLine      *int       `json:"original_line"`
	StartLine         *int       `json:"start_line"`
	OriginalStartLine *int       `json:"original_start_line"`
	Side              string     `json:"side"`
}

type Commit struct {
	OID string `json:"oid"`
}

type AutoMergeRequest struct {
	AuthorEmail    string  `json:"authorEmail"`
	CommitBody     *string `json:"commitBody"`
	CommitHeadline *string `json:"commitHeadline"`
	MergeMethod    string  `json:"mergeMethod"`
	EnabledAt      string  `json:"enabledAt"`
	EnabledBy      *Actor  `json:"enabledBy"`
}

// CheckContext carries a GitHub CheckRun or StatusContext. The type identifies
// which fields apply, and a pending check can have a null conclusion or time.
type CheckContext struct {
	Type string `json:"__typename"`
	*CheckRun
	*StatusContext
}

type CheckRun struct {
	Name          *string `json:"name"`
	WorkflowName  *string `json:"workflowName"`
	WorkflowEvent string  `json:"workflowEvent,omitempty"`
	Status        *string `json:"status"`
	Conclusion    *string `json:"conclusion"`
	StartedAt     *string `json:"startedAt"`
	CompletedAt   *string `json:"completedAt"`
	DetailsURL    *string `json:"detailsUrl"`
}

type StatusContext struct {
	Context     *string `json:"context"`
	State       *string `json:"state"`
	TargetURL   *string `json:"targetUrl"`
	CreatedAt   *string `json:"createdAt"`
	Description *string `json:"description"`
}
