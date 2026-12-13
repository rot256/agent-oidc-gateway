package statuspage

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
)

// TestApprovedHeadingIsGreen checks that only an approved request marks its
// heading as approved, and that the stylesheet colours that heading with the
// success colour.
func TestApprovedHeadingIsGreen(t *testing.T) {
	if !strings.Contains(statusCSS, ".page-heading.approved h1 { color: var(--success); }") {
		t.Error("style.css does not colour the approved heading with --success")
	}
	pair := grants.Pair{Permission: "sign:commit"}
	svc := &reviewRenderService{view: credservice.ApprovePageView{
		RequestID:    "deadbeef",
		RequestNonce: "11223344",
		ExpiresIn:    10 * time.Minute,
		Identity:     testReviewIdentity(),
		Terms:        "abcd",
		Pairs:        []grants.Pair{pair},
		PairViews:    []credservice.ApprovePairView{{Pair: pair, AccessDuration: time.Hour}},
	}}
	request := renderTestUI(t, svc, nil)
	for _, tc := range []struct {
		state    credservice.RequestState
		approved bool
	}{
		{credservice.RequestPending, false},
		{credservice.RequestApproved, true},
		{credservice.RequestDeclined, false},
		{credservice.RequestExpired, false},
		{credservice.RequestCanceled, false},
	} {
		t.Run(string(tc.state), func(t *testing.T) {
			svc.view.State = tc.state
			page := request(http.MethodGet, "/approve/deadbeef", nil)
			marker := `<div class="page-heading approved">`
			if tc.approved {
				expectPage(t, page, http.StatusOK, []string{marker + "\n    <h1>Access Approved</h1>"}, nil)
			} else {
				expectPage(t, page, http.StatusOK, nil, []string{marker})
			}
		})
	}
}
