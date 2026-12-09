package githubpolicy

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/rot256/agent-oidc-gateway/internal/github/githubapi"
	"github.com/rot256/agent-oidc-gateway/internal/grants/grantval"
)

// MaxListPageSize is the per-request maximum limit supported by gateway list routes.
const MaxListPageSize = 100

var viewerRelativeRE = regexp.MustCompile(`(?i)@me\b`)

// ValidateBranchName validates a git branch name against ref-format,
// target-length, and delimiter-injection rules for repository owner/repo.
func ValidateBranchName(owner, repo, branch string) error {
	if branch == "" || strings.ContainsAny(branch, ":@#?%\\") {
		return fmt.Errorf("invalid branch name %q", branch)
	}
	if len(owner)+1+len(repo)+1+len(branch) > grantval.MaxTargetLength {
		return fmt.Errorf("invalid branch name %q", branch)
	}
	if _, err := ParseRepoTarget(owner + "/" + repo); err != nil {
		return fmt.Errorf("invalid branch name %q", branch)
	}
	if err := validateBranch(branch); err != nil {
		return fmt.Errorf("invalid branch name %q", branch)
	}
	return nil
}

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

// ValidateListFilters validates all PR/issue list filter fields and returns
// the GraphQL state enum slice, the repository-scoped GitHub search query (if
// any), and any numeric milestone ID to resolve before re-running ScopedListSearch.
func ValidateListFilters(owner, repo, slug string, f ListFilters, pr bool) (states []string, search string, milestoneNum int, hasMilestoneNum bool, err error) {
	limit := f.Limit
	if limit == 0 {
		limit = 30
	}
	if f.State == "" {
		f.State = "open"
	}
	states = ListStates(f.State, pr)
	if len(states) == 0 || limit < 1 || limit > MaxListPageSize {
		return nil, "", 0, false, errors.New("invalid list state or limit")
	}
	if f.Head != "" && ValidateBranchName(owner, repo, f.Head) != nil {
		return nil, "", 0, false, errors.New("invalid head branch filter")
	}
	if f.Base != "" && ValidateBranchName(owner, repo, f.Base) != nil {
		return nil, "", 0, false, errors.New("invalid base branch filter")
	}
	search, err = ScopedListSearch(slug, f, pr)
	if err != nil {
		return nil, "", 0, false, err
	}
	if f.Milestone != "" {
		n, mErr := strconv.ParseInt(f.Milestone, 10, 64)
		if (mErr == nil && (n <= 0 || n > 2147483647)) || errors.Is(mErr, strconv.ErrRange) {
			return nil, "", 0, false, errors.New("invalid milestone number")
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
	if err != nil || len(f.Labels) > MaxListPageSize {
		return "", errors.New("invalid search or label count")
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
		{"milestone", f.Milestone}, {"head", f.Head}, {"base", f.Base},
	} {
		if term.value != "" && !appendSearchFilter(&query, term.key, term.value) {
			return "", errors.New("invalid search filter")
		}
	}
	for _, label := range f.Labels {
		if !appendSearchFilter(&query, "label", label) {
			return "", errors.New("invalid label filter")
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
		return nil, errors.New("invalid search keywords")
	}
	words := strings.Fields(search)
	for _, word := range words {
		switch strings.ToUpper(word) {
		case "OR", "AND", "NOT":
			return nil, errors.New("boolean operators unsupported")
		}
	}
	return words, nil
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
func ValidateCIRunsFilters(owner, repo string, in githubapi.CIRunsInput) error {
	limit := in.Limit
	if limit == 0 {
		limit = 20
	}
	if limit < 1 || limit > MaxListPageSize {
		return errors.New("invalid run list limit")
	}
	if in.Branch != "" {
		if err := ValidateBranchName(owner, repo, in.Branch); err != nil {
			return err
		}
	}
	for _, v := range []string{in.Branch, in.Actor, in.Status, in.Event, in.Created, in.Commit, in.Workflow} {
		if !utf8.ValidString(v) || len(v) > 256 || strings.IndexFunc(v, unicode.IsControl) >= 0 {
			return errors.New("invalid run filter value")
		}
	}
	if IsViewerRelative(in.Actor) {
		return errors.New("viewer-relative actor filter unsupported")
	}
	if in.Workflow != "" {
		lower := strings.ToLower(in.Workflow)
		id, err := strconv.ParseInt(in.Workflow, 10, 64)
		if err == nil || strings.HasSuffix(lower, ".yaml") || strings.HasSuffix(lower, ".yml") {
			if (err == nil && id <= 0) || strings.ContainsAny(in.Workflow, `/\%`) {
				return errors.New("invalid workflow selector")
			}
		}
	}
	return nil
}
