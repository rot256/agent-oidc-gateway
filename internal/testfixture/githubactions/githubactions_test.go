package githubactions

import (
	"net/http"
	"testing"
	"time"
)

func TestRerunRefusal(t *testing.T) {
	created := time.Date(2024, 2, 1, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name    string
		run     Run
		now     time.Time
		message string
	}{
		{"fresh", Run{CreatedAt: created, Attempt: 1, Status: "completed"}, created.Add(time.Hour), ""},
		{"last day", Run{CreatedAt: created, Attempt: 1, Status: "completed"}, created.Add(RerunWindow), ""},
		{"past 30 days", Run{CreatedAt: created, Attempt: 1, Status: "completed"}, created.Add(RerunWindow + time.Second), RerunExpiredMessage},
		{"last re-run", Run{CreatedAt: created, Attempt: MaxReruns, Status: "completed"}, created.Add(time.Hour), ""},
		{"re-run 50 times", Run{CreatedAt: created, Attempt: MaxReruns + 1, Status: "completed"}, created.Add(time.Hour), RerunLimitMessage},
		{"in progress", Run{CreatedAt: created, Attempt: 1, Status: "in_progress"}, created.Add(time.Hour), RerunInProgressMessage},
	} {
		status, body, refused := RerunRefusal(tc.run, tc.now)
		if tc.message == "" {
			if refused {
				t.Errorf("%s: refused with %d %v", tc.name, status, body)
			}
			continue
		}
		if !refused || status != http.StatusForbidden || body["message"] != tc.message {
			t.Errorf("%s: (%d, %v, %v), want 403 %q", tc.name, status, body, refused, tc.message)
		}
	}
}
