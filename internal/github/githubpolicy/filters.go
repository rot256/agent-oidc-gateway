package githubpolicy

import (
	"errors"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/rot256/agent-oidc-gateway/internal/github/githubapi"
)

// MaxListPageSize is the per-request maximum limit supported by gateway list routes.
const MaxListPageSize = 100

var viewerRelativeRE = regexp.MustCompile(`(?i)@me\b`)

// IsViewerRelative reports whether s contains a viewer-relative `@me` token.
func IsViewerRelative(s string) bool {
	return viewerRelativeRE.MatchString(s)
}

// ListFilters holds the filter parameters validated identically by the gateway
// (`pr-list` / `issue-list`) and the `gw gh` client routing check.
type ListFilters struct {
	State     string
	Head      string
	Base      string
	Author    string
	Assignee  string
	Milestone string
	Mention   string
	Search    string
	Labels    []string
	Draft     *bool
	Limit     int
}

// ListStates maps a normalized list state (`open`, `closed`, `merged`, `all`)
// to GitHub GraphQL state enum names, returning nil when state is unsupported.
func ListStates(state string, pr bool) []string {
	switch state {
	case "open":
		return []string{"OPEN"}
	case "closed":
		if pr {
			return []string{"CLOSED", "MERGED"}
		}
		return []string{"CLOSED"}
	case "merged":
		if pr {
			return []string{"MERGED"}
		}
	case "all":
		if pr {
			return []string{"OPEN", "CLOSED", "MERGED"}
		}
		return []string{"OPEN", "CLOSED"}
	}
	return nil
}

// FilterReason classifies why a GitHub list or CI runs filter failed validation.
type FilterReason string

const (
	FilterReasonStateOrLimit     FilterReason = "state_or_limit"
	FilterReasonMilestone        FilterReason = "milestone"
	FilterReasonSearchOrLabels   FilterReason = "search_or_labels"
	FilterReasonSearchFilter     FilterReason = "search_filter"
	FilterReasonLabelFilter      FilterReason = "label_filter"
	FilterReasonSearchKeywords   FilterReason = "search_keywords"
	FilterReasonBooleanOperator  FilterReason = "boolean_operator"
	FilterReasonBranchSearch     FilterReason = "branch_search"
	FilterReasonRunLimit         FilterReason = "run_limit"
	FilterReasonRunFilterValue   FilterReason = "run_filter_value"
	FilterReasonViewerRelative   FilterReason = "viewer_relative"
	FilterReasonWorkflowSelector FilterReason = "workflow_selector"
)

// ErrInvalidFilter is unwrapped by all *FilterError validation failures.
var ErrInvalidFilter = errors.New("invalid github filter")

// FilterError describes a typed GitHub list or CI runs filter validation failure.
type FilterError struct {
	Reason FilterReason
}

func (e *FilterError) Error() string {
	switch e.Reason {
	case FilterReasonStateOrLimit:
		return "invalid list state or limit"
	case FilterReasonMilestone:
		return "invalid milestone number"
	case FilterReasonSearchOrLabels:
		return "invalid search or label count"
	case FilterReasonSearchFilter:
		return "invalid search filter"
	case FilterReasonLabelFilter:
		return "invalid label filter"
	case FilterReasonSearchKeywords:
		return "invalid search keywords"
	case FilterReasonBooleanOperator:
		return "boolean operators unsupported"
	case FilterReasonBranchSearch:
		return "invalid branch search filter"
	case FilterReasonRunLimit:
		return "invalid run list limit"
	case FilterReasonRunFilterValue:
		return "invalid run filter value"
	case FilterReasonViewerRelative:
		return "viewer-relative actor filter unsupported"
	case FilterReasonWorkflowSelector:
		return "invalid workflow selector"
	default:
		return ErrInvalidFilter.Error()
	}
}

func (e *FilterError) Unwrap() error {
	return ErrInvalidFilter
}

// ValidateListFilters validates all PR/issue list filter fields and returns
// the GraphQL state enum slice, the repository-scoped GitHub search query (if
// any), and any numeric milestone ID to resolve before re-running ScopedListSearch.
func ValidateListFilters(slug string, f ListFilters, pr bool) (states []string, search string, milestoneNum int, hasMilestoneNum bool, err error) {
	limit := f.Limit
	if limit == 0 {
		limit = 30
	}
	if f.State == "" {
		f.State = "open"
	}
	states = ListStates(f.State, pr)
	if len(states) == 0 || limit < 1 || limit > MaxListPageSize {
		return nil, "", 0, false, &FilterError{Reason: FilterReasonStateOrLimit}
	}
	if f.Head != "" {
		if err := ValidateUTF8BranchName(f.Head); err != nil {
			return nil, "", 0, false, err
		}
	}
	if f.Base != "" {
		if err := ValidateUTF8BranchName(f.Base); err != nil {
			return nil, "", 0, false, err
		}
	}
	search, err = ScopedListSearch(slug, f, pr)
	if err != nil {
		return nil, "", 0, false, err
	}
	if f.Milestone != "" {
		n, mErr := strconv.ParseInt(f.Milestone, 10, 64)
		if (mErr == nil && (n <= 0 || n > 2147483647)) || errors.Is(mErr, strconv.ErrRange) {
			return nil, "", 0, false, &FilterError{Reason: FilterReasonMilestone}
		}
		if mErr == nil {
			milestoneNum = int(n)
			hasMilestoneNum = true
		}
	}
	return states, search, milestoneNum, hasMilestoneNum, nil
}

// ScopedListSearch builds the repository-scoped GitHub search query for
// `pr-list` and `issue-list`. Only the gateway adds qualifiers; quoting each
// keyword allows multiword searches without granting access to the query grammar.
func ScopedListSearch(slug string, f ListFilters, pr bool) (string, error) {
	if f.State == "" {
		f.State = "open"
	}
	words, err := listSearchKeywords(f.Search)
	if err != nil {
		return "", err
	}
	if len(f.Labels) > MaxListPageSize {
		return "", &FilterError{Reason: FilterReasonSearchOrLabels}
	}
	if len(words) == 0 && f.Author == "" && f.Assignee == "" && f.Draft == nil &&
		f.Milestone == "" && f.Mention == "" && len(f.Labels) == 0 {
		return "", nil
	}

	var query strings.Builder
	for _, word := range words {
		query.WriteString(`"` + word + `" `)
	}
	query.WriteString("repo:" + slug)
	if pr {
		query.WriteString(" is:pr")
	} else {
		query.WriteString(" is:issue")
	}
	if f.State != "all" {
		query.WriteString(" is:" + f.State)
	}
	for _, term := range []struct{ key, value string }{
		{"author", f.Author}, {"assignee", f.Assignee}, {"mentions", f.Mention},
		{"milestone", f.Milestone},
	} {
		if term.value != "" && !appendSearchFilter(&query, term.key, term.value) {
			return "", &FilterError{Reason: FilterReasonSearchFilter}
		}
	}
	for _, term := range []struct{ key, value string }{
		{"head", f.Head}, {"base", f.Base},
	} {
		if term.value != "" {
			if err := appendBranchSearchFilter(&query, term.key, term.value); err != nil {
				return "", err
			}
		}
	}
	for _, label := range f.Labels {
		if !appendSearchFilter(&query, "label", label) {
			return "", &FilterError{Reason: FilterReasonLabelFilter}
		}
	}
	if f.Draft != nil {
		if *f.Draft {
			query.WriteString(" draft:true")
		} else {
			query.WriteString(" draft:false")
		}
	}
	return query.String(), nil
}

func listSearchKeywords(search string) ([]string, error) {
	if !utf8.ValidString(search) || len(search) > 1024 || strings.ContainsAny(search, `:"\()`) ||
		strings.ContainsFunc(search, unsafeSearchRune) || viewerRelativeRE.MatchString(search) {
		return nil, &FilterError{Reason: FilterReasonSearchKeywords}
	}
	words := strings.Fields(search)
	for _, word := range words {
		switch strings.ToUpper(word) {
		case "OR", "AND", "NOT":
			return nil, &FilterError{Reason: FilterReasonBooleanOperator}
		}
	}
	return words, nil
}

func appendBranchSearchFilter(query *strings.Builder, key, value string) error {
	if err := ValidateUTF8BranchName(value); err != nil {
		return err
	}
	if strings.ContainsRune(value, '"') {
		return &FilterError{Reason: FilterReasonBranchSearch}
	}
	query.WriteString(" " + key + `:"` + value + `"`)
	return nil
}

func appendSearchFilter(query *strings.Builder, key, value string) bool {
	if !utf8.ValidString(value) || strings.TrimSpace(value) == "" || len(value) > 256 ||
		strings.ContainsAny(value, `"\`) || strings.ContainsFunc(value, unsafeSearchRune) ||
		viewerRelativeRE.MatchString(value) {
		return false
	}
	query.WriteString(" " + key + `:"` + value + `"`)
	return true
}

func unsafeSearchRune(r rune) bool {
	return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || (r != ' ' && unicode.IsSpace(r))
}

// ValidateCIRunsFilters validates all `ci-runs` (`gh run list`) filter values
// identically on the gateway and the `gw gh` client routing check.
func ValidateCIRunsFilters(in githubapi.CIRunsInput) error {
	limit := in.Limit
	if limit == 0 {
		limit = 20
	}
	if limit < 1 || limit > MaxListPageSize {
		return &FilterError{Reason: FilterReasonRunLimit}
	}
	if in.Branch != "" {
		if err := ValidateUTF8BranchName(in.Branch); err != nil {
			return err
		}
	}
	for _, v := range []string{in.Actor, in.Status, in.Event, in.Created, in.Commit, in.Workflow} {
		if !utf8.ValidString(v) || len(v) > 256 || strings.IndexFunc(v, unicode.IsControl) >= 0 {
			return &FilterError{Reason: FilterReasonRunFilterValue}
		}
	}
	if IsViewerRelative(in.Actor) {
		return &FilterError{Reason: FilterReasonViewerRelative}
	}
	if in.Workflow != "" {
		lower := strings.ToLower(in.Workflow)
		id, err := strconv.ParseInt(in.Workflow, 10, 64)
		if err == nil || strings.HasSuffix(lower, ".yaml") || strings.HasSuffix(lower, ".yml") {
			if (err == nil && id <= 0) || strings.ContainsAny(in.Workflow, `/\%`) {
				return &FilterError{Reason: FilterReasonWorkflowSelector}
			}
		}
	}
	return nil
}
