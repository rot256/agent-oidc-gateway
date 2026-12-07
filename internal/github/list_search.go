package github

import (
	"regexp"
	"strings"
	"unicode"
)

var viewerRelative = regexp.MustCompile(`(?i)@me\b`)

// Only the gateway can add qualifiers. Quoting each keyword still allows a
// normal multiword search without granting the caller access to the query grammar.
func listSearchKeywords(search string) ([]string, error) {
	if len(search) > 1024 || strings.ContainsAny(search, `:"\()`) ||
		strings.ContainsFunc(search, unsafeSearchRune) || viewerRelative.MatchString(search) {
		return nil, ErrInvalidInput
	}
	words := strings.Fields(search)
	for _, word := range words {
		switch strings.ToUpper(word) {
		case "OR", "AND", "NOT":
			return nil, ErrInvalidInput
		}
	}
	return words, nil
}

func scopedListSearch(slug string, f listFilters, pr bool) (string, error) {
	words, err := listSearchKeywords(f.search)
	if err != nil || len(f.labels) > 100 {
		return "", ErrInvalidInput
	}
	if len(words) == 0 && f.author == "" && f.assignee == "" && f.draft == nil &&
		f.milestone == "" && f.mention == "" && len(f.labels) == 0 {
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
		strings.ContainsFunc(value, unsafeSearchRune) || viewerRelative.MatchString(value) {
		return false
	}
	query.WriteString(" " + key + `:"` + value + `"`)
	return true
}

func unsafeSearchRune(r rune) bool {
	return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r != ' ' && unicode.IsSpace(r)
}
