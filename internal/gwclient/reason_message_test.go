package gwclient

import (
	"net/http"
	"strings"
	"testing"
)

// The gateway sends some codes for several causes, each with its own
// message. gw used to print one fixed phrase per code, so every 502
// upstream_unavailable read "gateway could not verify target with upstream
// service; retry", whether GitHub failed a query, its log storage failed or
// a repository lookup failed. gw now prints the gateway's message (bounded
// and sanitized) and keeps the code; codes with one cause keep their fixed
// description.
func TestReasonCodesPrintGatewayMessage(t *testing.T) {
	parse := func(status int, body string) error {
		return parseRemoteAPIError(&http.Response{StatusCode: status, Header: make(http.Header)}, []byte(body))
	}
	for _, tc := range []struct {
		status        int
		code, message string
		want          string
	}{
		{http.StatusBadGateway, "upstream_unavailable", "GitHub could not complete the request.",
			"gateway error (502 upstream_unavailable): GitHub could not complete the request."},
		{http.StatusBadGateway, "upstream_unavailable", "GitHub's log storage did not return the log archive. Try again.",
			"gateway error (502 upstream_unavailable): GitHub's log storage did not return the log archive. Try again."},
		{http.StatusForbidden, "upstream_forbidden", "GitHub refused the query: the gateway's GitHub token lacks an OAuth scope that this read needs. Retrying will not help.",
			"gateway error (403 upstream_forbidden): GitHub refused the query: the gateway's GitHub token lacks an OAuth scope that this read needs. Retrying will not help."},
		{http.StatusGone, "upstream_gone", "GitHub's log storage does not have these logs. Retrying will not help.",
			"gateway error (410 upstream_gone): GitHub's log storage does not have these logs. Retrying will not help."},
		{http.StatusBadGateway, "result_too_large", "The logs exceed the gateway's size limit.",
			"gateway error (502 result_too_large): The logs exceed the gateway's size limit."},
		{http.StatusTooManyRequests, "tokenize_capacity", "This identity's stored secret memory limit has been reached. Delete unused secrets with \"gw tokenize --delete\" and try again.",
			"gateway error (429 tokenize_capacity): This identity's stored secret memory limit has been reached. Delete unused secrets with \"gw tokenize --delete\" and try again."},
		// Without a message, the fixed description stays.
		{http.StatusBadGateway, "upstream_unavailable", "",
			"gateway error (502 upstream_unavailable): gateway could not verify target with upstream service; retry"},
		// A code with one cause keeps its fixed description.
		{http.StatusConflict, "head_changed", "The pull request head changed. Review the current tip before merging.",
			"gateway error (409 head_changed): pull request head changed; review the current tip before merging"},
		// A code gw does not know for this status shows no message.
		{http.StatusTeapot, "upstream_unavailable", "anything", "gateway error (418 upstream_unavailable)"},
	} {
		err := parse(tc.status, `{"error":{"code":"`+tc.code+`","message":"`+strings.ReplaceAll(tc.message, `"`, `\"`)+`"}}`)
		if got := err.Error(); got != tc.want {
			t.Errorf("%d %s %q: %q, want %q", tc.status, tc.code, tc.message, got, tc.want)
		}
	}
	// The message is sanitized and bounded like a policy explanation.
	err := parse(http.StatusBadGateway, `{"error":{"code":"upstream_unavailable","message":"GitHub failed.\u001b[31m`+strings.Repeat("é", 400)+`"}}`)
	if got := err.Error(); strings.ContainsRune(got, 0x1b) || len(got) > 600 || !strings.HasSuffix(got, "é") {
		t.Fatalf("message not sanitized and bounded on a rune boundary: %d bytes %q", len(got), got)
	}
}
