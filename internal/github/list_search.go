package github

import (
	"regexp"
	"slices"
	"strings"
	"unicode"
)

var (
	searchTokens     = regexp.MustCompile(`(?:[^"\\()\s]+|"[^"\\]*")+`)
	searchQualifiers = strings.Fields(`assignee author base closed commenter comments created draft head in
		involves is label linked merged milestone mentions no reason reactions review reviewed-by review-requested
		sort state status team-review-requested type updated`)
)

// Search admits issue and PR filters inside one authorized repo. Scope,
// Boolean grouping, and mixed quoted tokens are controlled by the gateway.
func scopedListSearch(slug string, f listFilters, pr bool) (string, error) {
	if len(f.labels) > 100 || !safeSearch(f.search) ||
		f.author == "@me" || f.assignee == "@me" || f.mention == "@me" {
		return "", ErrInvalidInput
	}
	if f.search == "" && f.author == "" && f.assignee == "" && f.draft == nil &&
		f.milestone == "" && f.mention == "" && len(f.labels) == 0 {
		return "", nil
	}

	var query strings.Builder
	if f.search != "" {
		query.WriteString(f.search + " ")
	}
	query.WriteString("repo:" + slug)
	if pr {
		query.WriteString(" is:pr")
	} else {
		query.WriteString(" is:issue")
	}
	if f.state != "all" {
		query.WriteString(" is:" + f.state)
	}
	for _, term := range []struct{ key, value string }{
		{"author", f.author}, {"assignee", f.assignee}, {"mentions", f.mention},
		{"milestone", f.milestone}, {"head", f.head}, {"base", f.base},
	} {
		if term.value != "" && !appendSearchFilter(&query, term.key, term.value) {
			return "", ErrInvalidInput
		}
	}
	for _, label := range f.labels {
		if !appendSearchFilter(&query, "label", label) {
			return "", ErrInvalidInput
		}
	}
	if f.draft != nil {
		if *f.draft {
			query.WriteString(" draft:true")
		} else {
			query.WriteString(" draft:false")
		}
	}
	return query.String(), nil
}

func appendSearchFilter(query *strings.Builder, key, value string) bool {
	if strings.TrimSpace(value) == "" || len(value) > 256 || strings.ContainsAny(value, `"\`) ||
		strings.ContainsFunc(value, unsafeSearchRune) {
		return false
	}
	query.WriteString(" " + key + `:"` + value + `"`)
	return true
}

func unsafeSearchRune(r rune) bool {
	return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r != ' ' && unicode.IsSpace(r)
}

func safeSearch(s string) bool {
	if len(s) > 1024 || strings.ContainsFunc(s, unsafeSearchRune) {
		return false
	}
	pos := 0
	for _, span := range searchTokens.FindAllStringIndex(s, -1) {
		if strings.TrimSpace(s[pos:span[0]]) != "" {
			return false
		}
		pos = span[1]
		token := s[span[0]:span[1]]
		beforeQuote, quoted, hasQuote := strings.Cut(token, `"`)
		if hasQuote && (strings.Count(quoted, `"`) != 1 || !strings.HasSuffix(quoted, `"`)) {
			return false
		}
		qualifier, value, hasQualifier := strings.Cut(strings.ToLower(beforeQuote), ":")
		if hasQualifier {
			if hasQuote && value != "" || !slices.Contains(searchQualifiers, strings.TrimPrefix(qualifier, "-")) {
				return false
			}
		} else if hasQuote && beforeQuote != "" || qualifier == "or" || qualifier == "and" || qualifier == "not" {
			return false
		}
	}
	return strings.TrimSpace(s[pos:]) == ""
}
