package main

import (
	"cmp"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf16"

	"github.com/rot256/agent-oidc-gateway/internal/ghtext"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubapi"
	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
	"github.com/rot256/agent-oidc-gateway/internal/strictjson"
)

const zeroTimeISO = "0001-01-01T00:00:00Z"

// Explicit allowlists of the native `gh 2.107.0` `--json` fields the gateway
// routes serve (§5.1). They are subsets of gh's fields; a request naming any
// other valid field is refused as not supported (refuseGHJSONFields).
var (
	issueViewJSONFields = []string{
		"assignees",
		"author",
		"body",
		"closed",
		"closedAt",
		"comments",
		"createdAt",
		"id",
		"labels",
		"milestone",
		"number",
		"projectItems",
		"reactionGroups",
		"state",
		"title",
		"updatedAt",
		"url",
	}

	prViewJSONFields = []string{
		"additions",
		"assignees",
		"author",
		"autoMergeRequest",
		"baseRefName",
		"body",
		"changedFiles",
		"closed",
		"closedAt",
		"comments",
		"createdAt",
		"deletions",
		"headRefName",
		"headRefOid",
		"headRepository",
		"headRepositoryOwner",
		"id",
		"isCrossRepository",
		"isDraft",
		"labels",
		"maintainerCanModify",
		"mergeCommit",
		"mergeStateStatus",
		"mergeable",
		"mergedAt",
		"mergedBy",
		"milestone",
		"number",
		"potentialMergeCommit",
		"projectItems",
		"reactionGroups",
		"reviewDecision",
		"reviewRequests",
		"reviews",
		"state",
		"statusCheckRollup",
		"title",
		"updatedAt",
		"url",
	}

	runListJSONFields = []string{
		"conclusion",
		"createdAt",
		"databaseId",
		"displayTitle",
		"event",
		"headBranch",
		"headSha",
		"name",
		"number",
		"startedAt",
		"status",
		"updatedAt",
		"url",
		"workflowDatabaseId",
		"workflowName",
	}
)

func parseAllowedJSONFields(rawFields, allowed []string) ([]string, bool) {
	if len(rawFields) == 0 {
		return nil, false
	}
	fields := make([]string, 0, len(rawFields))
	for _, f := range rawFields {
		if !slices.Contains(allowed, f) {
			return nil, false
		}
		if !slices.Contains(fields, f) {
			fields = append(fields, f)
		}
	}
	return fields, true
}

func renderPRViewText(pr *githubapi.PRViewResult) string {
	var b strings.Builder
	state := gwclient.SanitizeDisplayText(pr.State)
	if pr.State == "OPEN" && pr.IsDraft {
		state = "DRAFT"
	}
	author := gwclient.SanitizeDisplayText(ghAuthorDisplayName(pr.Author))
	milestone := ""
	if pr.Milestone != nil {
		milestone = gwclient.SanitizeDisplayText(pr.Milestone.Title)
	}
	autoMerge := "disabled"
	if pr.AutoMergeRequest != nil {
		enabler := ""
		if pr.AutoMergeRequest.EnabledBy != nil {
			enabler = gwclient.SanitizeDisplayText(pr.AutoMergeRequest.EnabledBy.Login)
		}
		autoMerge = fmt.Sprintf("enabled\t%s\t%s", enabler, gwclient.SanitizeDisplayText(strings.ToLower(pr.AutoMergeRequest.MergeMethod)))
	}

	fmt.Fprintf(&b, "title:\t%s\n", gwclient.SanitizeDisplayText(pr.Title))
	fmt.Fprintf(&b, "state:\t%s\n", state)
	fmt.Fprintf(&b, "author:\t%s\n", author)
	fmt.Fprintf(&b, "labels:\t%s\n", formatSortedLabels(pr.Labels))
	fmt.Fprintf(&b, "assignees:\t%s\n", formatAssignees(pr.Assignees))
	fmt.Fprintf(&b, "reviewers:\t%s\n", formatPRReviewers(pr))
	fmt.Fprintf(&b, "projects:\t%s\n", formatProjectItems(pr.ProjectItems))
	fmt.Fprintf(&b, "milestone:\t%s\n", milestone)
	fmt.Fprintf(&b, "number:\t%d\n", pr.Number)
	fmt.Fprintf(&b, "url:\t%s\n", gwclient.SanitizeDisplayText(pr.URL))
	fmt.Fprintf(&b, "additions:\t%d\n", pr.Additions)
	fmt.Fprintf(&b, "deletions:\t%d\n", pr.Deletions)
	fmt.Fprintf(&b, "auto-merge:\t%s\n", autoMerge)
	fmt.Fprintf(&b, "--\n%s\n", gwclient.SanitizeMultilineDisplayText(pr.Body))
	return b.String()
}

func renderIssueViewText(iss *githubapi.IssueViewResult) string {
	var b strings.Builder
	author := gwclient.SanitizeDisplayText(ghAuthorDisplayName(iss.Author))
	milestone := ""
	if iss.Milestone != nil {
		milestone = gwclient.SanitizeDisplayText(iss.Milestone.Title)
	}

	fmt.Fprintf(&b, "title:\t%s\n", gwclient.SanitizeDisplayText(iss.Title))
	fmt.Fprintf(&b, "state:\t%s\n", gwclient.SanitizeDisplayText(iss.State))
	fmt.Fprintf(&b, "author:\t%s\n", author)
	fmt.Fprintf(&b, "labels:\t%s\n", formatSortedLabels(iss.Labels))
	fmt.Fprintf(&b, "comments:\t%d\n", iss.CommentsCount)
	fmt.Fprintf(&b, "assignees:\t%s\n", formatAssignees(iss.Assignees))
	fmt.Fprintf(&b, "projects:\t%s\n", formatProjectItems(iss.ProjectItems))
	fmt.Fprintf(&b, "milestone:\t%s\n", milestone)
	// cli/cli v2.107.0 pkg/cmd/issue/view/view.go printRawIssuePreview.
	issueType := ""
	if iss.IssueType != nil {
		issueType = gwclient.SanitizeDisplayText(iss.IssueType.Name)
	}
	fmt.Fprintf(&b, "issue-type:\t%s\n", issueType)
	parent := ""
	if iss.Parent != nil {
		parent = formatLinkedIssueRef(*iss.Parent)
	}
	fmt.Fprintf(&b, "parent:\t%s\n", parent)
	fmt.Fprintf(&b, "sub-issues:\t%s\n", formatLinkedIssueRefs(iss.SubIssues))
	subIssuesCompleted := ""
	if iss.SubIssuesSummary.Total > 0 {
		subIssuesCompleted = fmt.Sprintf("%d/%d", iss.SubIssuesSummary.Completed, iss.SubIssuesSummary.Total)
	}
	fmt.Fprintf(&b, "sub-issues-completed:\t%s\n", subIssuesCompleted)
	fmt.Fprintf(&b, "blocked-by:\t%s\n", formatLinkedIssueRefs(iss.BlockedBy))
	fmt.Fprintf(&b, "blocking:\t%s\n", formatLinkedIssueRefs(iss.Blocking))
	fmt.Fprintf(&b, "number:\t%d\n", iss.Number)
	fmt.Fprintf(&b, "--\n%s\n", gwclient.SanitizeMultilineDisplayText(iss.Body))
	return b.String()
}

// formatLinkedIssueRef ports cli/cli v2.107.0 pkg/cmd/issue/view/view.go
// formatLinkedIssueRef (owner/repo#N).
func formatLinkedIssueRef(issue githubapi.LinkedIssue) string {
	return gwclient.SanitizeDisplayText(fmt.Sprintf("%s#%d", issue.Repository.NameWithOwner, issue.Number))
}

func formatLinkedIssueRefs(issues []githubapi.LinkedIssue) string {
	parts := make([]string, len(issues))
	for i, issue := range issues {
		parts[i] = formatLinkedIssueRef(issue)
	}
	return strings.Join(parts, ", ")
}

func formatSortedLabels(labels []githubapi.Label) string {
	if len(labels) == 0 {
		return ""
	}
	names := make([]string, len(labels))
	for i, l := range labels {
		names[i] = gwclient.SanitizeDisplayText(l.Name)
	}
	slices.SortStableFunc(names, func(a, b string) int {
		return cmp.Compare(strings.ToLower(a), strings.ToLower(b))
	})
	return strings.Join(names, ", ")
}

func formatAssignees(assignees []githubapi.Actor) string {
	if len(assignees) == 0 {
		return ""
	}
	names := make([]string, len(assignees))
	for i, a := range assignees {
		names[i] = gwclient.SanitizeDisplayText(ghUserDisplayName(a))
	}
	return strings.Join(names, ", ")
}

// Copilot logins and display name from cli/cli v2.107.0 api/queries_repo.go
// (CopilotAssigneeLogin, CopilotReviewerLogin, CopilotActorName).
const (
	ghCopilotAssigneeLogin = "copilot-swe-agent"
	ghCopilotReviewerLogin = "copilot-pull-request-reviewer"
	ghCopilotActorName     = "Copilot"
)

// ghActorDisplayName ports cli/cli v2.107.0 api/queries_repo.go
// actorDisplayName: Copilot logins render as "Copilot (AI)", bots as their
// login, and anyone else with a name as "login (Name)".
func ghActorDisplayName(typeName, login, name string) string {
	if login == ghCopilotReviewerLogin || login == ghCopilotAssigneeLogin || login == ghCopilotActorName {
		return ghCopilotActorName + " (AI)"
	}
	if typeName == "Bot" {
		return login
	}
	if name != "" {
		return login + " (" + name + ")"
	}
	return login
}

func ghActorName(a *githubapi.Actor) string {
	if a == nil || a.Name == nil {
		return ""
	}
	return *a.Name
}

// ghAuthorDisplayName ports cli/cli v2.107.0 api/queries_issue.go
// Author.DisplayName (gh selects the author's name only on User).
func ghAuthorDisplayName(a *githubapi.Actor) string {
	if a == nil {
		return ""
	}
	return ghActorDisplayName("", a.Login, ghActorName(a))
}

// ghUserDisplayName ports cli/cli v2.107.0 api/queries_repo.go
// GitHubUser.DisplayName, used for assignees.
func ghUserDisplayName(a githubapi.Actor) string {
	return ghActorDisplayName("", a.Login, ghActorName(&a))
}

// ghCommentAuthorDisplayName ports cli/cli v2.107.0 api/queries_issue.go
// CommentAuthor.DisplayName: gh selects only the login of comment and
// review authors.
func ghCommentAuthorDisplayName(a *githubapi.Actor) string {
	if a == nil {
		return ""
	}
	return ghActorDisplayName("", a.Login, "")
}

// formatProjectItems ports the Projects v2 part of cli/cli v2.107.0
// pkg/cmd/pr/view/view.go prProjectList and pkg/cmd/issue/view/view.go
// issueProjectList (classic project cards no longer exist on github.com).
func formatProjectItems(items []githubapi.ProjectItem) string {
	if len(items) == 0 {
		return ""
	}
	names := make([]string, 0, len(items))
	for _, item := range items {
		col := ""
		if item.Status != nil {
			col = item.Status.Name
		}
		if col == "" {
			col = "No Status"
		}
		names = append(names, gwclient.SanitizeDisplayText(item.Project.Title+" ("+col+")"))
	}
	return strings.Join(names, ", ")
}

func formatPRReviewers(pr *githubapi.PRViewResult) string {
	prAuthor := ""
	if pr.Author != nil {
		prAuthor = pr.Author.Login
	}
	// Apply native last-review-wins ordering across all reviews first, then
	// discard PENDING states so a newer pending review supersedes an older one.
	states := make(map[string]string)
	for _, r := range pr.Reviews {
		login := ""
		if r.Author != nil {
			login = r.Author.Login
		}
		if login == prAuthor {
			continue
		}
		display := gwclient.SanitizeDisplayText(ghCommentAuthorDisplayName(r.Author))
		if display == "" {
			display = "ghost"
		}
		states[display] = r.State
	}
	for _, rr := range pr.ReviewRequests {
		states[gwclient.SanitizeDisplayText(requestedReviewerDisplayName(rr.RequestedReviewer))] = "REQUESTED"
	}
	if len(states) == 0 {
		return ""
	}

	var completed, requested []string
	for name, st := range states {
		if st == "PENDING" {
			continue
		}
		if st == "REQUESTED" {
			requested = append(requested, fmt.Sprintf("%s (Requested)", name))
			continue
		}
		var label string
		switch st {
		case "APPROVED":
			label = "Approved"
		case "CHANGES_REQUESTED":
			label = "Changes requested"
		default:
			label = "Commented"
		}
		completed = append(completed, fmt.Sprintf("%s (%s)", name, label))
	}
	if len(completed) == 0 && len(requested) == 0 {
		return ""
	}
	sort.Strings(completed)
	sort.Strings(requested)
	return strings.Join(append(completed, requested...), ", ")
}

// requestedReviewerDisplayName ports cli/cli v2.107.0
// api/queries_pr_review.go RequestedReviewer.DisplayName. gh selects only
// User{login,name}, Bot{login} and Team{organization{login},name,slug}, so
// any other reviewer type renders as an empty name.
func requestedReviewerDisplayName(rev *githubapi.Reviewer) string {
	if rev == nil {
		return ""
	}
	switch rev.Type {
	case "Team":
		org := ""
		if rev.Organization != nil {
			org = rev.Organization.Login
		}
		return org + "/" + rev.Slug
	case "User":
		name := ""
		if rev.Name != nil {
			name = *rev.Name
		}
		return ghActorDisplayName(rev.Type, rev.Login, name)
	case "Bot":
		return ghActorDisplayName(rev.Type, rev.Login, "")
	default:
		return ghActorDisplayName(rev.Type, "", "")
	}
}

type rawCommentItem struct {
	author    string
	assoc     string
	edited    bool
	status    string
	body      string
	createdAt time.Time
}

func renderCommentsText(comments []githubapi.ConversationComment, reviews []githubapi.Review) string {
	var items []rawCommentItem
	for _, c := range comments {
		if c.IsMinimized {
			continue
		}
		author := gwclient.SanitizeDisplayText(ghCommentAuthorDisplayName(c.Author))
		assoc := strings.ToLower(gwclient.SanitizeDisplayText(c.AuthorAssociation))
		if assoc == "" {
			assoc = "none"
		}
		ts, _ := time.Parse(time.RFC3339Nano, c.CreatedAt)
		items = append(items, rawCommentItem{
			author:    author,
			assoc:     assoc,
			edited:    c.IncludesCreatedEdit,
			status:    "none",
			body:      gwclient.SanitizeMultilineDisplayText(c.Body),
			createdAt: ts,
		})
	}
	for _, r := range reviews {
		if r.State == "PENDING" {
			continue
		}
		if r.State == "COMMENTED" && r.Body == "" {
			continue
		}
		author := gwclient.SanitizeDisplayText(ghCommentAuthorDisplayName(r.Author))
		assoc := strings.ToLower(gwclient.SanitizeDisplayText(r.AuthorAssociation))
		if assoc == "" {
			assoc = "none"
		}
		status := strings.ReplaceAll(strings.ToLower(gwclient.SanitizeDisplayText(r.State)), "_", " ")
		if status == "" {
			status = "none"
		}
		var ts time.Time
		if r.SubmittedAt != nil {
			ts, _ = time.Parse(time.RFC3339Nano, *r.SubmittedAt)
		}
		items = append(items, rawCommentItem{
			author:    author,
			assoc:     assoc,
			edited:    false,
			status:    status,
			body:      gwclient.SanitizeMultilineDisplayText(r.Body),
			createdAt: ts,
		})
	}
	if len(items) == 0 {
		return ""
	}
	sort.SliceStable(items, func(i, j int) bool {
		return items[i].createdAt.Before(items[j].createdAt)
	})
	var b strings.Builder
	for _, it := range items {
		fmt.Fprintf(&b, "author:\t%s\nassociation:\t%s\nedited:\t%t\nstatus:\t%s\n--\n%s\n--\n",
			it.author, it.assoc, it.edited, it.status, it.body)
	}
	return b.String()
}

func renderRunListText(runs []githubapi.CIRunItem, now time.Time) string {
	if len(runs) == 0 {
		return ""
	}
	var b strings.Builder
	for _, r := range runs {
		title := gwclient.SanitizeDisplayText(r.DisplayTitle)
		if r.DisplayTitle == "" && r.HeadCommitMessage != "" {
			firstLine, _, _ := strings.Cut(r.HeadCommitMessage, "\n")
			firstLine = strings.TrimSuffix(firstLine, "\r")
			title = gwclient.SanitizeDisplayText(firstLine)
		}

		ageStr := r.CreatedAt
		if r.StartedAt != nil && *r.StartedAt != "" {
			ageStr = *r.StartedAt
		}
		started, sErr := time.Parse(time.RFC3339Nano, ageStr)
		var end time.Time
		var eErr error
		if strings.EqualFold(r.Status, "completed") {
			end, eErr = time.Parse(time.RFC3339Nano, r.UpdatedAt)
		} else {
			end = now.UTC()
		}
		var dur time.Duration
		if sErr == nil && eErr == nil && !started.IsZero() && !end.IsZero() {
			dur = end.Sub(started).Round(time.Second)
			if dur < 0 {
				dur = 0
			}
		}

		fmt.Fprintf(&b, "%s\t%s\t%s\t%s\t%s\t%s\t%d\t%s\t%s\n",
			gwclient.SanitizeDisplayText(r.Status),
			gwclient.SanitizeDisplayText(r.Conclusion),
			title,
			gwclient.SanitizeDisplayText(r.WorkflowName),
			gwclient.SanitizeDisplayText(r.HeadBranch),
			gwclient.SanitizeDisplayText(r.Event),
			r.ID,
			dur.String(),
			gwclient.SanitizeDisplayText(ageStr),
		)
	}
	return b.String()
}

// JSON export structs matching `gh 2.107.0` exact wire shapes and field ordering.

// ghJSONAssignee is cli/cli v2.107.0 api/queries_repo.go GitHubUser.
type ghJSONAssignee struct {
	ID         string `json:"id"`
	Login      string `json:"login"`
	Name       string `json:"name"`
	DatabaseID int64  `json:"databaseId"`
}

type ghJSONCommentAuthor struct {
	Login string `json:"login"`
}

type ghJSONLabel struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Color       string `json:"color"`
}

type ghJSONMilestone struct {
	Number      int     `json:"number"`
	Title       string  `json:"title"`
	Description string  `json:"description"`
	DueOn       *string `json:"dueOn"`
}

// ghJSONRepository is cli/cli v2.107.0 api/queries_pr.go PRRepository as
// exported for headRepository (databaseId and viewerPermission omitted).
type ghJSONRepository struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	NameWithOwner string `json:"nameWithOwner"`
}

type ghJSONRepoOwner struct {
	ID    string `json:"id"`
	Name  string `json:"name,omitempty"`
	Login string `json:"login"`
}

type ghJSONCommit struct {
	OID string `json:"oid"`
}

type ghJSONProjectItemStatus struct {
	OptionID string `json:"optionId"`
	Name     string `json:"name"`
}

type ghJSONProjectItem struct {
	Status ghJSONProjectItemStatus `json:"status"`
	Title  string                  `json:"title"`
}

type ghJSONReactionUsers struct {
	TotalCount int `json:"totalCount"`
}

type ghJSONReactionGroup struct {
	Content string              `json:"content"`
	Users   ghJSONReactionUsers `json:"users"`
}

type ghJSONComment struct {
	ID                  string                `json:"id"`
	Author              ghJSONCommentAuthor   `json:"author"`
	AuthorAssociation   string                `json:"authorAssociation"`
	Body                string                `json:"body"`
	CreatedAt           string                `json:"createdAt"`
	IncludesCreatedEdit bool                  `json:"includesCreatedEdit"`
	IsMinimized         bool                  `json:"isMinimized"`
	MinimizedReason     string                `json:"minimizedReason"`
	ReactionGroups      []ghJSONReactionGroup `json:"reactionGroups"`
	URL                 string                `json:"url"`
	ViewerDidAuthor     bool                  `json:"viewerDidAuthor"`
}

type ghJSONAutoMerge struct {
	AuthorEmail    string  `json:"authorEmail"`
	CommitBody     *string `json:"commitBody"`
	CommitHeadline *string `json:"commitHeadline"`
	MergeMethod    string  `json:"mergeMethod"`
	EnabledAt      string  `json:"enabledAt"`
	EnabledBy      any     `json:"enabledBy"`
}

type ghJSONReview struct {
	ID                  string                `json:"id"`
	Author              ghJSONCommentAuthor   `json:"author"`
	AuthorAssociation   string                `json:"authorAssociation"`
	Body                string                `json:"body"`
	SubmittedAt         *string               `json:"submittedAt"`
	IncludesCreatedEdit bool                  `json:"includesCreatedEdit"`
	ReactionGroups      []ghJSONReactionGroup `json:"reactionGroups"`
	State               string                `json:"state"`
	Commit              ghJSONCommit          `json:"commit"`
}

func derefTimeISO(p *string) string {
	if p == nil || *p == "" {
		return zeroTimeISO
	}
	return *p
}

// ghRESTTime renders a GitHub REST timestamp as gh 2.107.0's run and job
// exports do: pkg/cmd/run/shared decodes created_at, started_at and the
// like into time.Time and marshals them again, so a timestamp such as
// 2020-01-20T09:42:40.000-08:00 prints as 2020-01-20T09:42:40-08:00. A
// missing timestamp is the zero time.
func ghRESTTime(p *string) (string, error) {
	if p == nil || *p == "" {
		return zeroTimeISO, nil
	}
	var t time.Time
	if err := t.UnmarshalJSON(strconv.AppendQuote(nil, *p)); err != nil {
		return "", err
	}
	b, err := t.MarshalJSON()
	if err != nil {
		return "", err
	}
	return string(b[1 : len(b)-1]), nil
}

func exportGHAuthor(a *githubapi.Actor) map[string]any {
	if a != nil && a.ID != nil && *a.ID != "" {
		return map[string]any{
			"id":     *a.ID,
			"is_bot": false,
			"login":  a.Login,
			"name":   derefStr(a.Name),
		}
	}
	login := ""
	if a != nil {
		login = a.Login
	}
	if !strings.HasPrefix(login, "app/") {
		login = "app/" + login
	}
	return map[string]any{
		"is_bot": true,
		"login":  login,
	}
}

func exportAssignees(in []githubapi.Actor) []ghJSONAssignee {
	out := make([]ghJSONAssignee, len(in))
	for i, a := range in {
		out[i] = ghJSONAssignee{
			ID:    derefStr(a.ID),
			Login: a.Login,
			Name:  derefStr(a.Name),
		}
		if a.DatabaseID != nil {
			out[i].DatabaseID = *a.DatabaseID
		}
	}
	return out
}

func exportLabels(in []githubapi.Label) []ghJSONLabel {
	out := make([]ghJSONLabel, len(in))
	for i, l := range in {
		out[i] = ghJSONLabel{
			ID:          l.ID,
			Name:        l.Name,
			Description: derefStr(l.Description),
			Color:       l.Color,
		}
	}
	return out
}

func exportMilestone(m *githubapi.Milestone) *ghJSONMilestone {
	if m == nil {
		return nil
	}
	return &ghJSONMilestone{
		Number:      m.Number,
		Title:       m.Title,
		Description: derefStr(m.Description),
		DueOn:       m.DueOn,
	}
}

func exportProjectItems(in []githubapi.ProjectItem) []ghJSONProjectItem {
	out := make([]ghJSONProjectItem, len(in))
	for i, p := range in {
		var st ghJSONProjectItemStatus
		if p.Status != nil {
			st = ghJSONProjectItemStatus{
				OptionID: p.Status.OptionID,
				Name:     p.Status.Name,
			}
		}
		out[i] = ghJSONProjectItem{
			Status: st,
			Title:  p.Project.Title,
		}
	}
	return out
}

func exportReactionGroups(in []githubapi.ReactionGroup) []ghJSONReactionGroup {
	out := make([]ghJSONReactionGroup, len(in))
	for i, rg := range in {
		out[i] = ghJSONReactionGroup{
			Content: rg.Content,
			Users:   ghJSONReactionUsers{TotalCount: rg.Users.TotalCount},
		}
	}
	return out
}

func exportComments(in []githubapi.ConversationComment) []ghJSONComment {
	out := make([]ghJSONComment, len(in))
	for i, c := range in {
		login := ""
		if c.Author != nil {
			login = c.Author.Login
		}
		out[i] = ghJSONComment{
			ID:                  c.ID,
			Author:              ghJSONCommentAuthor{Login: login},
			AuthorAssociation:   c.AuthorAssociation,
			Body:                c.Body,
			CreatedAt:           c.CreatedAt,
			IncludesCreatedEdit: c.IncludesCreatedEdit,
			IsMinimized:         c.IsMinimized,
			MinimizedReason:     derefStr(c.MinimizedReason),
			ReactionGroups:      exportReactionGroups(c.ReactionGroups),
			URL:                 c.URL,
			ViewerDidAuthor:     c.ViewerDidAuthor,
		}
	}
	return out
}

func exportItemField(item *githubapi.ItemView, field string) any {
	switch field {
	case "assignees":
		return exportAssignees(item.Assignees)
	case "author":
		return exportGHAuthor(item.Author)
	case "body":
		return item.Body
	case "closed":
		return item.Closed
	case "closedAt":
		return item.ClosedAt
	case "comments":
		return exportComments(item.CommentsSlice())
	case "createdAt":
		return item.CreatedAt
	case "id":
		return item.ID
	case "labels":
		return exportLabels(item.Labels)
	case "milestone":
		return exportMilestone(item.Milestone)
	case "number":
		return item.Number
	case "projectItems":
		return exportProjectItems(item.ProjectItems)
	case "reactionGroups":
		return exportReactionGroups(item.ReactionGroups)
	case "state":
		return item.State
	case "title":
		return item.Title
	case "updatedAt":
		return item.UpdatedAt
	case "url":
		return item.URL
	default:
		return nil
	}
}

func exportReviewRequests(in []githubapi.ReviewRequest) []any {
	out := make([]any, 0, len(in))
	for _, rr := range in {
		rev := rr.RequestedReviewer
		if rev == nil {
			continue
		}
		switch rev.Type {
		case "User":
			out = append(out, map[string]any{
				"__typename": "User",
				"login":      rev.Login,
			})
		case "Team":
			slug := rev.Slug
			if rev.Organization != nil && rev.Organization.Login != "" && slug != "" {
				slug = rev.Organization.Login + "/" + slug
			}
			out = append(out, map[string]any{
				"__typename": "Team",
				"name":       derefStr(rev.Name),
				"slug":       slug,
			})
		}
	}
	return out
}

func exportReviews(in []githubapi.Review) []ghJSONReview {
	out := make([]ghJSONReview, len(in))
	for i, r := range in {
		login := ""
		if r.Author != nil {
			login = r.Author.Login
		}
		oid := ""
		if r.Commit != nil {
			oid = r.Commit.OID
		}
		out[i] = ghJSONReview{
			ID:                  r.ID,
			Author:              ghJSONCommentAuthor{Login: login},
			AuthorAssociation:   r.AuthorAssociation,
			Body:                r.Body,
			SubmittedAt:         r.SubmittedAt,
			IncludesCreatedEdit: false,
			ReactionGroups:      exportReactionGroups(r.ReactionGroups),
			State:               r.State,
			Commit:              ghJSONCommit{OID: oid},
		}
	}
	return out
}

func exportStatusCheckRollup(in []githubapi.CheckContext) []any {
	out := make([]any, 0, len(in))
	for _, c := range in {
		switch c.Type {
		case "CheckRun":
			var cr githubapi.CheckRun
			if c.CheckRun != nil {
				cr = *c.CheckRun
			}
			out = append(out, map[string]any{
				"__typename":   "CheckRun",
				"completedAt":  derefTimeISO(cr.CompletedAt),
				"conclusion":   derefStr(cr.Conclusion),
				"detailsUrl":   derefStr(cr.DetailsURL),
				"name":         derefStr(cr.Name),
				"startedAt":    derefTimeISO(cr.StartedAt),
				"status":       derefStr(cr.Status),
				"workflowName": derefStr(cr.WorkflowName),
			})
		case "StatusContext":
			var sc githubapi.StatusContext
			if c.StatusContext != nil {
				sc = *c.StatusContext
			}
			out = append(out, map[string]any{
				"__typename": "StatusContext",
				"context":    derefStr(sc.Context),
				"startedAt":  derefTimeISO(sc.CreatedAt),
				"state":      derefStr(sc.State),
				"targetUrl":  derefStr(sc.TargetURL),
			})
		}
	}
	return out
}

func marshalCompactJSONLine(v any) ([]byte, error) {
	raw, err := strictjson.Marshal(v, jsonv2.Deterministic(true))
	if err != nil {
		return nil, err
	}
	raw, err = ghAPIJSONStrings(raw)
	if err != nil {
		return nil, err
	}
	return append(escapeJSONTerminalRunes(raw, false), '\n'), nil
}

// errGHJSONUnterminated is an encoded document whose last string never
// ends; strictjson.Marshal never produces one.
var errGHJSONUnterminated = errors.New("unterminated JSON string")

// ghAPIJSONStrings rewrites every string in raw, a JSON document gw
// encoded from the gateway's data, to what gh 2.107.0 reads for it:
// go-gh v2.17.1's API transport turns control characters in GitHub's JSON
// responses into caret notation (ghtext.APIString). Everything else in raw
// stays as it is.
func ghAPIJSONStrings(raw []byte) ([]byte, error) {
	out := make([]byte, 0, len(raw))
	for i := 0; i < len(raw); {
		if raw[i] != '"' {
			out = append(out, raw[i])
			i++
			continue
		}
		end := i + 1
		for end < len(raw) && raw[end] != '"' {
			if raw[end] == '\\' {
				end++
			}
			end++
		}
		if end >= len(raw) {
			return nil, errGHJSONUnterminated
		}
		tok := raw[i : end+1]
		i = end + 1
		var s string
		if err := strictjson.Unmarshal(tok, &s); err != nil {
			return nil, err
		}
		api := ghtext.APIString(s)
		if api == s {
			out = append(out, tok...)
			continue
		}
		enc, err := strictjson.Marshal(api)
		if err != nil {
			return nil, err
		}
		out = append(out, enc...)
	}
	return out, nil
}

// escapeJSONTerminalRunes escapes DEL, control runes (preserving structural
// newlines when keepNewline is true), and Unicode format/BiDi/joiner characters
// (unicode.Cf) as JSON \uXXXX escapes (or UTF-16 surrogate pairs above U+FFFF)
// so JSON output remains exact when decoded while never emitting raw terminal
// controls or invisible format characters.
func escapeJSONTerminalRunes(raw []byte, keepNewline bool) []byte {
	var escaped strings.Builder
	escaped.Grow(len(raw))
	for _, r := range string(raw) {
		if keepNewline && r == '\n' {
			escaped.WriteByte('\n')
			continue
		}
		if r == 0x7f || !unicode.IsPrint(r) || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Variation_Selector, r) || unicode.Is(unicode.Other_Default_Ignorable_Code_Point, r) {
			if r <= 0xFFFF {
				fmt.Fprintf(&escaped, "\\u%04x", r)
			} else {
				r1, r2 := utf16.EncodeRune(r)
				fmt.Fprintf(&escaped, "\\u%04x\\u%04x", r1, r2)
			}
			continue
		}
		escaped.WriteRune(r)
	}
	return []byte(escaped.String())
}

func renderIssueViewJSON(iss *githubapi.IssueViewResult, fields []string) ([]byte, error) {
	m := make(map[string]any, len(fields))
	for _, f := range fields {
		m[f] = exportItemField(&iss.ItemView, f)
	}
	return marshalCompactJSONLine(m)
}

func renderPRViewJSON(pr *githubapi.PRViewResult, fields []string) ([]byte, error) {
	return marshalCompactJSONLine(exportPRViewMap(pr, fields))
}

func renderRunListJSON(runs []githubapi.CIRunItem, fields []string) ([]byte, error) {
	out := make([]map[string]any, len(runs))
	for i, r := range runs {
		m := make(map[string]any, len(fields))
		for _, f := range fields {
			var err error
			switch f {
			case "conclusion":
				m[f] = r.Conclusion
			case "createdAt":
				m[f], err = ghRESTTime(&r.CreatedAt)
			case "databaseId":
				m[f] = r.ID
			case "displayTitle":
				m[f] = r.DisplayTitle
			case "event":
				m[f] = r.Event
			case "headBranch":
				m[f] = r.HeadBranch
			case "headSha":
				m[f] = r.HeadSHA
			case "name":
				m[f] = r.Name
			case "number":
				m[f] = r.Number
			case "startedAt":
				m[f], err = ghRESTTime(r.StartedAt)
			case "status":
				m[f] = r.Status
			case "updatedAt":
				m[f], err = ghRESTTime(&r.UpdatedAt)
			case "url":
				m[f] = r.HTMLURL
			case "workflowDatabaseId":
				m[f] = r.WorkflowID
			case "workflowName":
				m[f] = r.WorkflowName
			}
			if err != nil {
				return nil, err
			}
		}
		out[i] = m
	}
	return marshalCompactJSONLine(out)
}
