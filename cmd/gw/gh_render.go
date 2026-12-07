package main

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf16"

	"github.com/rot256/agent-oidc-gateway/internal/github/githubapi"
	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
)

const zeroTimeISO = "0001-01-01T00:00:00Z"

// Explicit allowlists of complete native `gh 2.46.0` `--json` fields (§5.1).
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

func parseJSONFieldList(rawFields []string, hasValue bool, allowed []string) ([]string, string, bool) {
	if !hasValue || len(rawFields) == 0 {
		var b strings.Builder
		b.WriteString("Specify one or more comma-separated fields for `--json`:\n")
		for _, f := range allowed {
			b.WriteString("  ")
			b.WriteString(f)
			b.WriteByte('\n')
		}
		return nil, b.String(), false
	}

	var fields []string
	for _, f := range rawFields {
		if !slices.Contains(allowed, f) {
			var b strings.Builder
			fmt.Fprintf(&b, "Unknown JSON field: %q\nAvailable fields:\n", gwclient.SanitizeDisplayText(f))
			for _, af := range allowed {
				b.WriteString("  ")
				b.WriteString(af)
				b.WriteByte('\n')
			}
			return nil, b.String(), false
		}
		if !slices.Contains(fields, f) {
			fields = append(fields, f)
		}
	}
	return fields, "", true
}

func renderPRViewText(pr *githubapi.PRViewResult) string {
	var b strings.Builder
	state := gwclient.SanitizeDisplayText(pr.State)
	if pr.State == "OPEN" && pr.IsDraft {
		state = "DRAFT"
	}
	author := ""
	if pr.Author != nil {
		author = gwclient.SanitizeDisplayText(pr.Author.Login)
	}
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
	// gh 2.46.0 text view only rendered retired classic projectCards; Projects v2 are exposed via --json projectItems.
	fmt.Fprintf(&b, "projects:\t\n")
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
	author := ""
	if iss.Author != nil {
		author = gwclient.SanitizeDisplayText(iss.Author.Login)
	}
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
	// gh 2.46.0 text view only rendered retired classic projectCards; Projects v2 are exposed via --json projectItems.
	fmt.Fprintf(&b, "projects:\t\n")
	fmt.Fprintf(&b, "milestone:\t%s\n", milestone)
	fmt.Fprintf(&b, "number:\t%d\n", iss.Number)
	fmt.Fprintf(&b, "--\n%s\n", gwclient.SanitizeMultilineDisplayText(iss.Body))
	return b.String()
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
		names[i] = gwclient.SanitizeDisplayText(a.Login)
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
		display := gwclient.SanitizeDisplayText(login)
		if display == "" {
			display = "ghost"
		}
		states[display] = r.State
	}
	for _, rr := range pr.ReviewRequests {
		name := requestedReviewerDisplayName(rr.RequestedReviewer)
		if name == "" {
			continue
		}
		states[gwclient.SanitizeDisplayText(name)] = "REQUESTED"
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

func requestedReviewerDisplayName(rev *githubapi.Reviewer) string {
	if rev == nil {
		return ""
	}
	switch rev.Type {
	case "User", "Bot", "Mannequin":
		return rev.Login
	case "Team", "EnterpriseTeam":
		if rev.Organization != nil && rev.Organization.Login != "" && rev.Slug != "" {
			return rev.Organization.Login + "/" + rev.Slug
		}
		if rev.Slug != "" {
			return rev.Slug
		}
		if rev.Name != nil {
			return *rev.Name
		}
		return ""
	default:
		return ""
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
		author := ""
		if c.Author != nil {
			author = gwclient.SanitizeDisplayText(c.Author.Login)
		}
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
		author := ""
		if r.Author != nil {
			author = gwclient.SanitizeDisplayText(r.Author.Login)
		}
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

// JSON export structs matching `gh 2.46.0` exact wire shapes and field ordering.

type ghJSONAssignee struct {
	ID    string `json:"id"`
	Login string `json:"login"`
	Name  string `json:"name"`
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

type ghJSONRepository struct {
	ID   string `json:"id"`
	Name string `json:"name"`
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

func scrubStr(s string) string {
	return gwclient.ScrubSecrets(s)
}

func scrubStrPtr(p *string) *string {
	if p == nil {
		return nil
	}
	v := scrubStr(*p)
	return &v
}

func derefScrub(p *string) string {
	if p == nil {
		return ""
	}
	return scrubStr(*p)
}

func derefTimeISO(p *string) string {
	if p == nil || *p == "" {
		return zeroTimeISO
	}
	return scrubStr(*p)
}

func exportGHAuthor(a *githubapi.Actor) map[string]any {
	if a != nil && a.ID != nil && *a.ID != "" {
		return map[string]any{
			"id":     scrubStr(*a.ID),
			"is_bot": false,
			"login":  scrubStr(a.Login),
			"name":   derefScrub(a.Name),
		}
	}
	login := ""
	if a != nil {
		login = scrubStr(a.Login)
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
			ID:    derefScrub(a.ID),
			Login: scrubStr(a.Login),
			Name:  derefScrub(a.Name),
		}
	}
	return out
}

func exportLabels(in []githubapi.Label) []ghJSONLabel {
	out := make([]ghJSONLabel, len(in))
	for i, l := range in {
		out[i] = ghJSONLabel{
			ID:          scrubStr(l.ID),
			Name:        scrubStr(l.Name),
			Description: derefScrub(l.Description),
			Color:       scrubStr(l.Color),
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
		Title:       scrubStr(m.Title),
		Description: derefScrub(m.Description),
		DueOn:       scrubStrPtr(m.DueOn),
	}
}

func exportProjectItems(in []githubapi.ProjectItem) []ghJSONProjectItem {
	out := make([]ghJSONProjectItem, len(in))
	for i, p := range in {
		var st ghJSONProjectItemStatus
		if p.Status != nil {
			st = ghJSONProjectItemStatus{
				OptionID: scrubStr(p.Status.OptionID),
				Name:     scrubStr(p.Status.Name),
			}
		}
		out[i] = ghJSONProjectItem{
			Status: st,
			Title:  scrubStr(p.Project.Title),
		}
	}
	return out
}

func exportReactionGroups(in []githubapi.ReactionGroup) []ghJSONReactionGroup {
	out := make([]ghJSONReactionGroup, len(in))
	for i, rg := range in {
		out[i] = ghJSONReactionGroup{
			Content: scrubStr(rg.Content),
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
			login = scrubStr(c.Author.Login)
		}
		out[i] = ghJSONComment{
			ID:                  scrubStr(c.ID),
			Author:              ghJSONCommentAuthor{Login: login},
			AuthorAssociation:   scrubStr(c.AuthorAssociation),
			Body:                scrubStr(c.Body),
			CreatedAt:           scrubStr(c.CreatedAt),
			IncludesCreatedEdit: c.IncludesCreatedEdit,
			IsMinimized:         c.IsMinimized,
			MinimizedReason:     derefScrub(c.MinimizedReason),
			ReactionGroups:      exportReactionGroups(c.ReactionGroups),
			URL:                 scrubStr(c.URL),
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
		return scrubStr(item.Body)
	case "closed":
		return item.Closed
	case "closedAt":
		return scrubStrPtr(item.ClosedAt)
	case "comments":
		return exportComments(item.Comments)
	case "createdAt":
		return scrubStr(item.CreatedAt)
	case "id":
		return scrubStr(item.ID)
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
		return scrubStr(item.State)
	case "title":
		return scrubStr(item.Title)
	case "updatedAt":
		return scrubStr(item.UpdatedAt)
	case "url":
		return scrubStr(item.URL)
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
				"login":      scrubStr(rev.Login),
			})
		case "Team":
			slug := rev.Slug
			if rev.Organization != nil && rev.Organization.Login != "" && slug != "" {
				slug = rev.Organization.Login + "/" + slug
			}
			out = append(out, map[string]any{
				"__typename": "Team",
				"name":       derefScrub(rev.Name),
				"slug":       scrubStr(slug),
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
			login = scrubStr(r.Author.Login)
		}
		oid := ""
		if r.Commit != nil {
			oid = scrubStr(r.Commit.OID)
		}
		out[i] = ghJSONReview{
			ID:                  scrubStr(r.ID),
			Author:              ghJSONCommentAuthor{Login: login},
			AuthorAssociation:   scrubStr(r.AuthorAssociation),
			Body:                scrubStr(r.Body),
			SubmittedAt:         scrubStrPtr(r.SubmittedAt),
			IncludesCreatedEdit: false,
			ReactionGroups:      exportReactionGroups(r.ReactionGroups),
			State:               scrubStr(r.State),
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
				"conclusion":   derefScrub(cr.Conclusion),
				"detailsUrl":   derefScrub(cr.DetailsURL),
				"name":         derefScrub(cr.Name),
				"startedAt":    derefTimeISO(cr.StartedAt),
				"status":       derefScrub(cr.Status),
				"workflowName": derefScrub(cr.WorkflowName),
			})
		case "StatusContext":
			var sc githubapi.StatusContext
			if c.StatusContext != nil {
				sc = *c.StatusContext
			}
			out = append(out, map[string]any{
				"__typename": "StatusContext",
				"context":    derefScrub(sc.Context),
				"startedAt":  derefTimeISO(sc.CreatedAt),
				"state":      derefScrub(sc.State),
				"targetUrl":  derefScrub(sc.TargetURL),
			})
		}
	}
	return out
}

func marshalCompactJSONLine(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	line := strings.TrimSuffix(buf.String(), "\n")
	// Escape DEL, C1 controls (U+0080..U+009F), and Unicode format/BiDi controls
	// (unicode.Cf) as JSON \uXXXX (or UTF-16 surrogate pairs above U+FFFF) while
	// keeping JSON \n, \r, and \t escapes intact. String values are scrubbed
	// before encoding; scrubbing the encoded line could cross JSON delimiters.
	var escaped strings.Builder
	escaped.Grow(len(line) + 1)
	for _, r := range line {
		if r == 0x7f || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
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
	return append([]byte(escaped.String()), '\n'), nil
}

func renderIssueViewJSON(iss *githubapi.IssueViewResult, fields []string) ([]byte, error) {
	m := make(map[string]any, len(fields))
	for _, f := range fields {
		m[f] = exportItemField(&iss.ItemView, f)
	}
	return marshalCompactJSONLine(m)
}

func renderPRViewJSON(pr *githubapi.PRViewResult, fields []string) ([]byte, error) {
	m := make(map[string]any, len(fields))
	for _, f := range fields {
		switch f {
		case "additions":
			m[f] = pr.Additions
		case "autoMergeRequest":
			if pr.AutoMergeRequest == nil {
				m[f] = nil
			} else {
				m[f] = ghJSONAutoMerge{
					AuthorEmail:    scrubStr(pr.AutoMergeRequest.AuthorEmail),
					CommitBody:     scrubStrPtr(pr.AutoMergeRequest.CommitBody),
					CommitHeadline: scrubStrPtr(pr.AutoMergeRequest.CommitHeadline),
					MergeMethod:    scrubStr(pr.AutoMergeRequest.MergeMethod),
					EnabledAt:      scrubStr(pr.AutoMergeRequest.EnabledAt),
					EnabledBy:      exportGHAuthor(pr.AutoMergeRequest.EnabledBy),
				}
			}
		case "baseRefName":
			m[f] = scrubStr(pr.BaseRefName)
		case "changedFiles":
			m[f] = pr.ChangedFiles
		case "deletions":
			m[f] = pr.Deletions
		case "headRefName":
			m[f] = scrubStr(pr.HeadRefName)
		case "headRefOid":
			m[f] = scrubStr(pr.HeadRefOID)
		case "headRepository":
			if pr.HeadRepository == nil {
				m[f] = nil
			} else {
				m[f] = ghJSONRepository{
					ID:   scrubStr(pr.HeadRepository.ID),
					Name: scrubStr(pr.HeadRepository.Name),
				}
			}
		case "headRepositoryOwner":
			var owner ghJSONRepoOwner
			if pr.HeadRepositoryOwner != nil {
				owner = ghJSONRepoOwner{
					ID:    derefScrub(pr.HeadRepositoryOwner.ID),
					Name:  derefScrub(pr.HeadRepositoryOwner.Name),
					Login: scrubStr(pr.HeadRepositoryOwner.Login),
				}
			}
			m[f] = owner
		case "isCrossRepository":
			m[f] = pr.IsCrossRepository
		case "isDraft":
			m[f] = pr.IsDraft
		case "maintainerCanModify":
			m[f] = pr.MaintainerCanModify
		case "mergeCommit":
			if pr.MergeCommit == nil {
				m[f] = nil
			} else {
				m[f] = ghJSONCommit{OID: scrubStr(pr.MergeCommit.OID)}
			}
		case "mergeStateStatus":
			m[f] = scrubStr(pr.MergeStateStatus)
		case "mergeable":
			m[f] = scrubStr(pr.Mergeable)
		case "mergedAt":
			m[f] = scrubStrPtr(pr.MergedAt)
		case "mergedBy":
			if pr.MergedBy == nil {
				m[f] = nil
			} else {
				m[f] = exportGHAuthor(pr.MergedBy)
			}
		case "potentialMergeCommit":
			if pr.PotentialMergeCommit == nil {
				m[f] = nil
			} else {
				m[f] = ghJSONCommit{OID: scrubStr(pr.PotentialMergeCommit.OID)}
			}
		case "reviewDecision":
			m[f] = derefScrub(pr.ReviewDecision)
		case "reviewRequests":
			m[f] = exportReviewRequests(pr.ReviewRequests)
		case "reviews":
			m[f] = exportReviews(pr.Reviews)
		case "statusCheckRollup":
			m[f] = exportStatusCheckRollup(pr.StatusCheckRollup)
		default:
			m[f] = exportItemField(&pr.ItemView, f)
		}
	}
	return marshalCompactJSONLine(m)
}

func renderRunListJSON(runs []githubapi.CIRunItem, fields []string) ([]byte, error) {
	out := make([]map[string]any, len(runs))
	for i, r := range runs {
		m := make(map[string]any, len(fields))
		for _, f := range fields {
			switch f {
			case "conclusion":
				m[f] = scrubStr(r.Conclusion)
			case "createdAt":
				m[f] = scrubStr(r.CreatedAt)
			case "databaseId":
				m[f] = r.ID
			case "displayTitle":
				m[f] = scrubStr(r.DisplayTitle)
			case "event":
				m[f] = scrubStr(r.Event)
			case "headBranch":
				m[f] = scrubStr(r.HeadBranch)
			case "headSha":
				m[f] = scrubStr(r.HeadSHA)
			case "name":
				m[f] = scrubStr(r.Name)
			case "number":
				m[f] = r.Number
			case "startedAt":
				m[f] = derefTimeISO(r.StartedAt)
			case "status":
				m[f] = scrubStr(r.Status)
			case "updatedAt":
				m[f] = scrubStr(r.UpdatedAt)
			case "url":
				m[f] = scrubStr(r.HTMLURL)
			case "workflowDatabaseId":
				m[f] = r.WorkflowID
			case "workflowName":
				m[f] = scrubStr(r.WorkflowName)
			}
		}
		out[i] = m
	}
	return marshalCompactJSONLine(out)
}
