package grantval

import (
	"strconv"
	"strings"
	"time"
)

// MaxLifetime is the hard limit on every finite grant lifetime: what an
// agent asks for and what an operator configures as a default or maximum.
const MaxLifetime = 365 * 24 * time.Hour

// ParseLifetime parses a finite grant lifetime: a Go duration ("30m",
// "2h30m") or whole or fractional days ("7d", "1.5d"). It reports false
// unless the result is positive and at most MaxLifetime.
func ParseLifetime(s string) (time.Duration, bool) {
	var d time.Duration
	var err error
	if days, ok := strings.CutSuffix(s, "d"); ok && !strings.ContainsAny(days, "hmsuµμn") {
		d, err = time.ParseDuration(days + "h")
		if err != nil || d <= 0 || d > MaxLifetime/24 {
			return 0, false
		}
		d *= 24
	} else {
		d, err = time.ParseDuration(s)
	}
	if err != nil || d <= 0 || d > MaxLifetime {
		return 0, false
	}
	return d, true
}

// FormatLifetime formats a positive lifetime in the shortest form
// ParseLifetime reads back: whole days as "7d", otherwise a Go duration
// without trailing zero units ("1h30m" rather than "1h30m0s").
func FormatLifetime(d time.Duration) string {
	if d > 0 && d%(24*time.Hour) == 0 {
		return strconv.FormatInt(int64(d/(24*time.Hour)), 10) + "d"
	}
	s := d.String()
	if strings.HasSuffix(s, "m0s") {
		s = strings.TrimSuffix(s, "0s")
	}
	if strings.HasSuffix(s, "h0m") {
		s = strings.TrimSuffix(s, "0m")
	}
	return s
}
