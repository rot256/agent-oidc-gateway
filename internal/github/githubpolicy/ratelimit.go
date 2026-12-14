package githubpolicy

import (
	"net/http"
	"strconv"
	"strings"
	"time"
)

// maxRateLimitWait bounds a wait read from GitHub's headers, which are
// not believed beyond a day.
const maxRateLimitWait = 24 * time.Hour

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
// GitHub's documented rules
// (https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api#exceeding-the-rate-limit):
// a rate limit answers 403 or 429 (a 429 always is one); "if the
// retry-after response header is present, you should not retry your
// request until after that many seconds has elapsed"; "if the
// x-ratelimit-remaining header is 0, you should not retry your request
// until after the time, in UTC epoch seconds, specified by the
// x-ratelimit-reset header"; "otherwise, wait for at least one minute".
// When both apply, the wait ends after both: an exhausted primary quota
// is not retried before its reset because a secondary limit allows it
// sooner. The wait is whole seconds, at least one and at most
// maxRateLimitWait. The message is never consulted.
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
	var wait time.Duration
	known := false
	if n, err := strconv.ParseInt(retryAfter, 10, 64); err == nil && n >= 0 {
		wait, known = time.Duration(min(n, int64(maxRateLimitWait/time.Second)))*time.Second, true
	}
	if reset, err := strconv.ParseInt(strings.TrimSpace(header.Get("X-RateLimit-Reset")), 10, 64); exhausted && err == nil {
		wait, known = max(wait, time.Unix(reset, 0).Sub(now)), true
	}
	if !known {
		wait = defaultRateLimitWait
	}
	wait = (wait + time.Second - 1).Truncate(time.Second)
	return min(max(wait, time.Second), maxRateLimitWait), true
}
