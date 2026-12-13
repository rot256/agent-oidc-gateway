package githubapi

// GitHub Projects (v2) operations. A project is named by its owner's login
// and its number; the gateway resolves whether the owner is a user or an
// organization, as gh does.
const (
	ProjectList        = "project-list"
	ProjectView        = "project-view"
	ProjectFieldList   = "project-field-list"
	ProjectItemList    = "project-item-list"
	ProjectItemFind    = "project-item-find"
	ProjectItemAdd     = "project-item-add"
	ProjectItemCreate  = "project-item-create"
	ProjectItemEdit    = "project-item-edit"
	ProjectDraftEdit   = "project-draft-edit"
	ProjectItemArchive = "project-item-archive"
	ProjectItemDelete  = "project-item-delete"
	ProjectEdit        = "project-edit"

	// MaxProjectLimit bounds the number of projects, fields or items a list
	// operation returns.
	MaxProjectLimit = 1000
)

// ProjectListInput lists the projects of Owner that the identity may read:
// at most Limit of them, in GitHub's order. Closed projects are counted
// toward Limit and left in the result, as gh does before it filters them.
type ProjectListInput struct {
	Owner string `json:"owner"`
	Limit int    `json:"limit"`
}

// ProjectListResult is the readable projects of an owner. TotalCount is the
// number of projects of the owner the identity may read.
type ProjectListResult struct {
	OwnerLogin string    `json:"owner_login"`
	Projects   []Project `json:"projects"`
	TotalCount int       `json:"total_count"`
}

// ProjectInput names one project.
type ProjectInput struct {
	Owner  string `json:"owner"`
	Number int    `json:"number"`
}

// ProjectViewInput views one project with its first page of fields
// (IncludeFields) or none.
type ProjectViewInput struct {
	Owner         string `json:"owner"`
	Number        int    `json:"number"`
	IncludeFields bool   `json:"include_fields,omitzero"`
}

// ProjectListPageInput lists at most Limit fields or items of a project.
type ProjectListPageInput struct {
	Owner  string `json:"owner"`
	Number int    `json:"number"`
	Limit  int    `json:"limit"`
}

// Project is a ProjectV2. OwnerType is GitHub's type name of the owner,
// User or Organization.
type Project struct {
	Number           int            `json:"number"`
	URL              string         `json:"url"`
	ShortDescription string         `json:"short_description"`
	Public           bool           `json:"public"`
	Closed           bool           `json:"closed"`
	Title            string         `json:"title"`
	ID               string         `json:"id"`
	Readme           string         `json:"readme"`
	OwnerType        string         `json:"owner_type"`
	OwnerLogin       string         `json:"owner_login"`
	ItemCount        int            `json:"item_count"`
	FieldCount       int            `json:"field_count"`
	Fields           []ProjectField `json:"fields,omitempty"`
	// FieldsHasNextPage: more fields exist than Fields holds.
	FieldsHasNextPage bool            `json:"fields_has_next_page,omitzero"`
	Items             []ProjectV2Item `json:"items,omitempty"`
}

// ProjectField is a ProjectV2FieldConfiguration. Type is its GraphQL type
// name (ProjectV2Field, ProjectV2IterationField or
// ProjectV2SingleSelectField); an unknown type leaves the other fields empty,
// as gh reads it.
type ProjectField struct {
	Type     string               `json:"type"`
	ID       string               `json:"id"`
	Name     string               `json:"name"`
	DataType string               `json:"data_type"`
	Options  []ProjectFieldOption `json:"options,omitempty"`
}

// ProjectFieldOption is an option of a single select field.
type ProjectFieldOption struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// ProjectV2Item is a ProjectV2Item (an item of a project). ContentType is the content's GraphQL type
// name: Issue, PullRequest or DraftIssue. It is empty when the item has no
// content the identity may see: GitHub redacted it, or it is an issue or
// pull request in a repository the identity may not read. The gateway then
// leaves out the content and every field value derived from it.
type ProjectV2Item struct {
	ID          string              `json:"id"`
	ContentType string              `json:"content_type"`
	Title       string              `json:"title"`
	Body        string              `json:"body"`
	Number      int                 `json:"number"`
	URL         string              `json:"url"`
	Repository  string              `json:"repository"`
	DraftID     string              `json:"draft_id"`
	FieldValues []ProjectFieldValue `json:"field_values"`
}

// ProjectFieldValue is one ProjectV2ItemFieldValue. Type is its GraphQL type
// name; the fields that type carries are set, the others are zero.
type ProjectFieldValue struct {
	Type         string                 `json:"type"`
	Field        ProjectField           `json:"field"`
	Date         string                 `json:"date,omitempty"`
	Text         string                 `json:"text,omitempty"`
	Name         string                 `json:"name,omitempty"`
	Number       float64                `json:"number,omitzero"`
	Title        string                 `json:"title,omitempty"`
	StartDate    string                 `json:"start_date,omitempty"`
	Duration     int                    `json:"duration,omitzero"`
	IterationID  string                 `json:"iteration_id,omitempty"`
	Labels       []string               `json:"labels,omitempty"`
	Milestone    *ProjectMilestone      `json:"milestone,omitempty"`
	PullRequests []string               `json:"pull_requests,omitempty"`
	Repository   string                 `json:"repository,omitempty"`
	Users        []string               `json:"users,omitempty"`
	Reviewers    []ProjectFieldReviewer `json:"reviewers,omitempty"`
}

// ProjectMilestone is the milestone of a milestone field value.
type ProjectMilestone struct {
	Title       string `json:"title"`
	Description string `json:"description"`
	DueOn       string `json:"due_on"`
}

// ProjectFieldReviewer is one reviewer of a reviewer field value: Type is
// Team, User or another GraphQL type name; Name is the team name or user
// login.
type ProjectFieldReviewer struct {
	Type string `json:"type"`
	Name string `json:"name"`
}

// ProjectV2ItemResult is one project item, as a mutation returns it.
type ProjectV2ItemResult struct {
	Item ProjectV2Item `json:"item"`
}

// ProjectItemFindInput finds the item of the issue or pull request at URL on
// a project.
type ProjectItemFindInput struct {
	Owner  string `json:"owner"`
	Number int    `json:"number"`
	URL    string `json:"url"`
}

// ProjectItemFindResult is the project's ID and the item's ID; InProject is
// false when the issue or pull request is not on the project.
type ProjectItemFindResult struct {
	ProjectID string `json:"project_id"`
	ItemID    string `json:"item_id,omitempty"`
	InProject bool   `json:"in_project"`
}

// ProjectItemAddInput adds the issue or pull request at URL to a project.
type ProjectItemAddInput struct {
	Owner  string `json:"owner"`
	Number int    `json:"number"`
	URL    string `json:"url"`
}

// ProjectItemCreateInput creates a draft issue on a project.
type ProjectItemCreateInput struct {
	Owner  string `json:"owner"`
	Number int    `json:"number"`
	Title  string `json:"title"`
	Body   string `json:"body"`
}

// ProjectItemInput names one item of a project, for archive (Undo:
// unarchive) and delete.
type ProjectItemInput struct {
	Owner  string `json:"owner"`
	Number int    `json:"number"`
	ItemID string `json:"item_id"`
	Undo   bool   `json:"undo,omitzero"`
}

// ProjectItemDeleteResult is the ID of the deleted item.
type ProjectItemDeleteResult struct {
	DeletedItemID string `json:"deleted_item_id"`
}

// ProjectItemEditInput sets (or with Clear removes) one field value of an
// item, all named by node ID, as gh's item-edit sends them. Exactly one of
// Text, Number, Date, SingleSelectOptionID and IterationID is set unless
// Clear is.
type ProjectItemEditInput struct {
	ProjectID            string   `json:"project_id"`
	ItemID               string   `json:"item_id"`
	FieldID              string   `json:"field_id"`
	Text                 *string  `json:"text,omitzero"`
	Number               *float64 `json:"number,omitzero"`
	Date                 *string  `json:"date,omitzero"`
	SingleSelectOptionID *string  `json:"single_select_option_id,omitzero"`
	IterationID          *string  `json:"iteration_id,omitzero"`
	Clear                bool     `json:"clear,omitzero"`
}

// ProjectDraftEditInput updates a draft issue named by its DI_ node ID.
// A nil Title or Body keeps the current one.
type ProjectDraftEditInput struct {
	DraftID string  `json:"draft_id"`
	Title   *string `json:"title,omitzero"`
	Body    *string `json:"body,omitzero"`
}

// ProjectDraftResult is a draft issue after an edit.
type ProjectDraftResult struct {
	ID    string `json:"id"`
	Title string `json:"title"`
	Body  string `json:"body"`
}

// ProjectEditInput updates a project. Nil fields are left unchanged.
type ProjectEditInput struct {
	Owner            string  `json:"owner"`
	Number           int     `json:"number"`
	Title            *string `json:"title,omitzero"`
	ShortDescription *string `json:"short_description,omitzero"`
	Readme           *string `json:"readme,omitzero"`
	Public           *bool   `json:"public,omitzero"`
	Closed           *bool   `json:"closed,omitzero"`
}
