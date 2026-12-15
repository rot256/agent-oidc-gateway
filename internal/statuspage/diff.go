package statuspage

import "strings"

type intentDiffKind string

const (
	intentDiffContext intentDiffKind = "context"
	intentDiffRemoved intentDiffKind = "removed"
	intentDiffAdded   intentDiffKind = "added"

	maxIntentDiffMatrixCells = 250_000
)

type intentDiffLine struct {
	Kind   intentDiffKind
	Prefix string
	Text   string
}

func splitIntentLines(text string) []string {
	if text == "" {
		return nil
	}
	norm := strings.TrimSuffix(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	return strings.Split(norm, "\n")
}

// computeIntentSideDiff computes a line-level comparison between the currently
// approved intent text and a proposed replacement intent text, returning
// annotated lines for the current panel (context / removed) and the proposed
// panel (context / added).
func computeIntentSideDiff(oldText, newText string) (currentLines, proposedLines []intentDiffLine) {
	a := splitIntentLines(oldText)
	b := splitIntentLines(newText)
	m, n := len(a), len(b)
	if m == 0 && n == 0 {
		return nil, nil
	}
	if m*n > maxIntentDiffMatrixCells {
		currentLines = make([]intentDiffLine, m)
		for i, line := range a {
			currentLines[i] = intentDiffLine{Kind: intentDiffRemoved, Prefix: "-", Text: line}
		}
		proposedLines = make([]intentDiffLine, n)
		for j, line := range b {
			proposedLines[j] = intentDiffLine{Kind: intentDiffAdded, Prefix: "+", Text: line}
		}
		return currentLines, proposedLines
	}

	// Bottom-up LCS lengths table stored flat: dp[i*(n+1)+j] is LCS(a[i:], b[j:]).
	cols := n + 1
	dp := make([]int, (m+1)*cols)
	for i := m - 1; i >= 0; i-- {
		row := i * cols
		nextRow := (i + 1) * cols
		for j := n - 1; j >= 0; j-- {
			if a[i] == b[j] {
				dp[row+j] = dp[nextRow+j+1] + 1
			} else if dp[nextRow+j] >= dp[row+j+1] {
				dp[row+j] = dp[nextRow+j]
			} else {
				dp[row+j] = dp[row+j+1]
			}
		}
	}

	currentLines = make([]intentDiffLine, 0, m)
	proposedLines = make([]intentDiffLine, 0, n)
	i, j := 0, 0
	for i < m && j < n {
		if a[i] == b[j] {
			currentLines = append(currentLines, intentDiffLine{Kind: intentDiffContext, Prefix: " ", Text: a[i]})
			proposedLines = append(proposedLines, intentDiffLine{Kind: intentDiffContext, Prefix: " ", Text: b[j]})
			i++
			j++
		} else if dp[(i+1)*cols+j] >= dp[i*cols+j+1] {
			currentLines = append(currentLines, intentDiffLine{Kind: intentDiffRemoved, Prefix: "-", Text: a[i]})
			i++
		} else {
			proposedLines = append(proposedLines, intentDiffLine{Kind: intentDiffAdded, Prefix: "+", Text: b[j]})
			j++
		}
	}
	for ; i < m; i++ {
		currentLines = append(currentLines, intentDiffLine{Kind: intentDiffRemoved, Prefix: "-", Text: a[i]})
	}
	for ; j < n; j++ {
		proposedLines = append(proposedLines, intentDiffLine{Kind: intentDiffAdded, Prefix: "+", Text: b[j]})
	}
	return currentLines, proposedLines
}
