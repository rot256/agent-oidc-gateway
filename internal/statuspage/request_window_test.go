package statuspage

import (
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
)

// TestApprovePageCountdownLongWindow checks the approval page countdown for
// windows of an hour or more: the server-rendered text shows hours and
// minutes instead of a minute count such as "1440 min", and the countdown
// script gets the full remaining seconds.
func TestApprovePageCountdownLongWindow(t *testing.T) {
	pair := grants.Pair{Permission: "sign:commit"}
	for _, tc := range []struct {
		left time.Duration
		want string
	}{
		{24 * time.Hour, "24 h"},
		{23*time.Hour + 59*time.Minute + 30*time.Second, "24 h"},
		{2*time.Hour + 5*time.Minute, "2 h 5 min"},
		{time.Hour, "1 h"},
		{59*time.Minute + 30*time.Second, "1 h"},
		{59 * time.Minute, "59 min"},
		{30 * time.Second, "30 s"},
	} {
		t.Run(tc.left.String(), func(t *testing.T) {
			deadline := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
			svc := &reviewRenderService{view: credservice.ApprovePageView{
				RequestID:    "deadbeef",
				RequestNonce: "11223344",
				State:        credservice.RequestPending,
				ExpiresAt:    deadline,
				ExpiresIn:    tc.left,
				Identity:     testReviewIdentity(),
				Terms:        "abcd",
				Pairs:        []grants.Pair{pair},
				PairViews:    []credservice.ApprovePairView{{Pair: pair, AccessDuration: time.Hour}},
			}}
			page := renderTestUI(t, svc, nil)(http.MethodGet, "/approve/deadbeef", nil)
			expectPage(t, page, http.StatusOK, []string{
				`data-remaining-seconds="` + strconv.Itoa(int((tc.left+time.Second-1)/time.Second)) + `"`,
				`datetime="` + deadline.Format(time.RFC3339) + `">` + tc.want + `</time>`,
			}, nil)
		})
	}
}
