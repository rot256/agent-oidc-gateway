//go:build !gw_gh

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	api "github.com/rot256/agent-oidc-gateway/internal/github/githubapi"
	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
)

// runScenarioPRLifecycle exercises PR create, view, stale-SHA merge refusal,
// and exact-SHA merge against the in-process gateway's typed GitHub endpoints
// using the workspace's enrolled mTLS identity. When #107 (gw gh) lands, build
// with -tags=gw_gh (or drop this fallback) to run the gw gh CLI path instead.
func runScenarioPRLifecycle(t *testing.T, sc scenarioContext) {
	t.Helper()
	ctx := context.Background()
	sess, err := gwclient.OpenGatewaySession(ctx, gwclient.SessionOptions{
		Cwd: sc.wsDir,
		Getenv: func(k string) string {
			switch k {
			case gwclient.EnvOrigin:
				return sc.origin
			case gwclient.EnvServerCert:
				return sc.pinFile
			default:
				return ""
			}
		},
		Mode: gwclient.CallModeWrapper,
	})
	if err != nil {
		t.Fatalf("OpenGatewaySession for PR lifecycle: %v", err)
	}
	defer sess.Close()

	postJSON := func(op string, payload any) (int, []byte) {
		t.Helper()
		raw, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, sc.origin+api.Prefix+op, bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := sess.HTTPClient.Do(req)
		if err != nil {
			t.Fatalf("POST %s: %v", op, err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, body
	}

	body := "Signed feature PR"
	status, raw := postJSON(api.PRCreate, api.PRCreateInput{
		Repo:  scenarioRepoSlug,
		Title: "Add signed feature",
		Body:  &body,
		Head:  sc.branchName,
		Base:  "main",
	})
	if status != http.StatusOK {
		t.Fatalf("pr-create status=%d body=%s", status, raw)
	}
	var created api.PRMutationResult
	if err := json.Unmarshal(raw, &created); err != nil {
		t.Fatal(err)
	}
	if created.Number != 1 || created.HeadSHA != sc.headSHA || created.HeadRef != sc.branchName {
		t.Fatalf("unexpected pr-create result: %+v", created)
	}

	status, raw = postJSON(api.PRView, api.ViewInput{
		Repo:   scenarioRepoSlug,
		Number: created.Number,
	})
	if status != http.StatusOK {
		t.Fatalf("pr-view status=%d body=%s", status, raw)
	}
	if !strings.Contains(string(raw), "Add signed feature") || !strings.Contains(string(raw), sc.headSHA) {
		t.Fatalf("pr-view missing expected title or head SHA: %s", raw)
	}

	// Merge with a stale/wrong head SHA must be rejected.
	wrongSHA := strings.Repeat("0", 40)
	if wrongSHA == sc.headSHA {
		wrongSHA = strings.Repeat("1", 40)
	}
	status, raw = postJSON(api.PRMerge, api.PRMergeInput{
		Repo:            scenarioRepoSlug,
		Number:          created.Number,
		Method:          "squash",
		ExpectedHeadSHA: wrongSHA,
	})
	if status == http.StatusOK {
		t.Fatalf("pr-merge with wrong head SHA unexpectedly succeeded: %s", raw)
	}

	// Merge with exact reviewed head SHA succeeds.
	status, raw = postJSON(api.PRMerge, api.PRMergeInput{
		Repo:            scenarioRepoSlug,
		Number:          created.Number,
		Method:          "squash",
		ExpectedHeadSHA: sc.headSHA,
	})
	if status != http.StatusOK {
		t.Fatalf("pr-merge with expected head SHA status=%d body=%s", status, raw)
	}
	if !strings.Contains(string(raw), sc.headSHA) {
		t.Fatalf("pr-merge response missing merged SHA: %s", raw)
	}
}
