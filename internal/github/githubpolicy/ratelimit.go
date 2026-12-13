package githubpolicy

import (
	"net/http"
	"strconv"
	"strings"
	"time"
)

// maxRateLimitWait bounds the wait read from GitHub's headers. GitHub's
// primary limits reset within an hour; a larger value is not believed.
const maxRateLimitWait = time.Hour

// defaultRateLimitWait is the wait GitHub asks for when a rate limit
// response carries neither Retry-After nor a reset time: "wait for at
// least one minute before retrying".
const defaultRateLimitWait = time.Minute

// RateLimitError is a GitHub response that refused a request for a rate
// limit, primary or secondary. RetryAfter is how long GitHub asks the
// client to wait, read from its headers (see RateLimitWait).
type RateLimitError struct {
	RetryAfter time.Duration
}

func (e *RateLimitError) Error() string {
	return "GitHub rate limit exceeded; retry after " + e.RetryAfter.String()
}

// Unwrap makes a rate-limited repository lookup a failed lookup.
func (e *RateLimitError) Unwrap() error { return ErrRepoLookupFailed }

// RateLimitWait reports whether a GitHub response refused the request for a
// rate limit and, if so, how long to wait before retrying. It follows
// GitHub's documented signals
// (https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api#exceeding-the-rate-limit):
// a primary limit answers 403 or 429 with x-ratelimit-remaining 0, and the
// client waits until x-ratelimit-reset (UTC epoch seconds); a secondary
// limit answers 403 or 429, with retry-after (seconds) when GitHub says how
// long to wait. A 429 is always a rate limit. Without either header the
// wait is GitHub's "at least one minute". The wait is whole seconds, at
// least one and at most an hour. The message is never consulted.
func RateLimitWait(status int, header http.Header, now time.Time) (time.Duration, bool) {
	retryAfter := strings.TrimSpace(header.Get("Retry-After"))
	exhausted := strings.TrimSpace(header.Get("X-RateLimit-Remaining")) == "0"
	switch status {
	case http.StatusTooManyRequests:
	case http.StatusForbidden:
		if retryAfter == "" && !exhausted {
			return 0, false
		}
	default:
		return 0, false
	}
	wait := defaultRateLimitWait
	if n, err := strconv.ParseInt(retryAfter, 10, 64); err == nil && n >= 0 {
		wait = time.Duration(min(n, int64(maxRateLimitWait/time.Second))) * time.Second
	} else if reset, err := strconv.ParseInt(strings.TrimSpace(header.Get("X-RateLimit-Reset")), 10, 64); exhausted && err == nil {
		wait = time.Unix(reset, 0).Sub(now)
	}
	wait = (wait + time.Second - 1).Truncate(time.Second)
	return min(max(wait, time.Second), maxRateLimitWait), true
}
