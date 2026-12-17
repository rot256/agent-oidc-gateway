package statuspage

import (
	"net/http"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/credservice"
)

func TestApprovalResultMarks(t *testing.T) {
	svc := &reviewRenderService{view: credservice.ApprovePageView{
		RequestID:    "deadbeef",
		RequestNonce: "11223344",
		ExpiresIn:    10 * time.Minute,
		Identity:     testReviewIdentity(),
		Terms:        "abcd",
		Intent:       &credservice.ApproveIntentView{IntentID: "test-intent", Text: "Fix the flaky tests in acme/widgets.", Lifetime: time.Hour},
	}}
	request := renderTestUI(t, svc, nil)
	for _, state := range []credservice.RequestState{
		credservice.RequestPending, credservice.RequestApproved, credservice.RequestDeclined,
		credservice.RequestExpired, credservice.RequestCanceled,
	} {
		t.Run(string(state), func(t *testing.T) {
			svc.view.State = state
			svc.view.ApprovedGrantsActive = state == credservice.RequestApproved
			page := request(http.MethodGet, "/approve/deadbeef", nil)
			var want []string
			absent := []string{"This intent is active", "No intent was activated", "View active agents"}
			for _, mark := range []string{"approved", "declined"} {
				asset := "/static/" + mark
				if string(state) == mark {
					want = append(want, asset+".svg?v=", asset+"-dark.svg?v=")
				} else {
					absent = append(absent, asset+".svg", asset+"-dark.svg")
				}
			}
			expectPage(t, page, http.StatusOK, want, absent)
		})
	}
}
