package main

import (
	"bytes"
	"testing"
	"time"
)

// GitHub refuses re-runs of a workflow run created more than 30 days ago,
// re-run the maximum number of times, or still in progress (403; see
// internal/testfixture/githubactions). gw gh run rerun reports each as the
// typed upstream_forbidden refusal and never says to retry, exits 1 as gh
// does for a failed rerun, and leaves the run as it was.
func TestGHRunRerunRefusedByGitHub(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	h := startGHGatewayHarness(t, now, 7*24*time.Hour, 30*24*time.Hour)
	wsDir := t.TempDir()
	h.enrollWorkspace(t, wsDir, "agent")
	h.grantPairs(t, wsDir, "github:actions:write=Acme/widgets")

	const wantRefusal = "gw gh: gateway error (403 upstream_forbidden): GitHub refused the request: the gateway's GitHub credential may lack the permission, GitHub may not allow this action on the target, or GitHub may be applying a secondary rate limit. Retrying immediately will not help.\n"
	for _, tc := range []struct {
		name, runsMode, rerunMode string
		args                      []string
		wantRefused               bool
	}{
		{name: "accepted", runsMode: "populated", args: []string{"100"}},
		{name: "expired", runsMode: "populated", rerunMode: "expired", args: []string{"100"}, wantRefused: true},
		{name: "expired failed jobs", runsMode: "populated", rerunMode: "expired", args: []string{"100", "--failed"}, wantRefused: true},
		{name: "attempt limit", runsMode: "populated", rerunMode: "attempt_limit", args: []string{"100"}, wantRefused: true},
		{name: "in progress", runsMode: "in_progress", args: []string{"100"}, wantRefused: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := h.upstream.state
			st.mu.Lock()
			st.runsMode, st.rerunMode = tc.runsMode, tc.rerunMode
			st.mu.Unlock()
			t.Cleanup(func() {
				st.mu.Lock()
				st.runsMode, st.rerunMode = "populated", ""
				st.mu.Unlock()
			})
			writes := st.writes.Load()
			var out, errOut bytes.Buffer
			code := run(t.Context(), append([]string{"gh", "run", "rerun", "-R", "Acme/widgets"}, tc.args...), wsDir, h.getenvMap(nil), &out, &errOut, h.Now)
			if !tc.wantRefused {
				if code != 0 || out.String() != "" || errOut.String() != "" || st.writes.Load() != writes+1 {
					t.Fatalf("code=%d out=%q err=%q writes=%d", code, out.String(), errOut.String(), st.writes.Load()-writes)
				}
				return
			}
			e := errOut.String()
			if code != 1 || out.String() != "" || e != wantRefusal || st.writes.Load() != writes {
				t.Fatalf("code=%d out=%q err=%q writes=%d, want exit 1, %q, no write", code, out.String(), e, st.writes.Load()-writes, wantRefusal)
			}
		})
	}
}
