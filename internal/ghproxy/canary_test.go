package ghproxy

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/grants/grantval"
)

func TestNativeCanaryWrites(t *testing.T) {
	if os.Getenv("GHPROXY_CANARY_WRITE") != "1" {
		t.Skip("set GHPROXY_CANARY_WRITE=1 for disposable private-canary branches")
	}
	c, node := liveCanary(t)
	p := testGateway(t, canary, node, c.token, "https://api.github.com", "https://github.com", http.DefaultTransport)
	const repoPath = "/repos/" + canary
	// Both disposable branches start at main. Require main to have no
	// workflow files before pushing or opening the test PR.
	if err := c.request(t.Context(), http.MethodGet, repoPath+"/contents/.github/workflows?ref=main", nil); !errors.Is(err, upstreamStatus(404)) {
		t.Fatalf("canary workflow preflight expected no workflow directory, got %v", err)
	}

	prefix := "agent/gh-proxy-spike/" + strconv.FormatInt(time.Now().UnixNano(), 36)
	base, head := prefix+"/base", prefix+"/head"
	forbiddenBranch := "gh-proxy-denied/" + filepath.Base(prefix)
	var prNumber atomic.Int64
	p.mergeTarget = func(ctx context.Context, id string) (grantval.Target, error) {
		num := prNumber.Load()
		if num == 0 {
			return grantval.Target{}, errUnmapped
		}
		var pr struct {
			Node string `json:"node_id"`
			Base struct {
				Ref  string `json:"ref"`
				Repo struct {
					Name string `json:"full_name"`
				} `json:"repo"`
			} `json:"base"`
		}
		if err := c.request(ctx, http.MethodGet, fmt.Sprintf("%s/pulls/%d", repoPath, num), &pr); err != nil {
			return grantval.Target{}, errUnmapped
		}
		if pr.Node != id || pr.Base.Repo.Name != canary || pr.Base.Ref != base {
			return grantval.Target{}, errUnmapped
		}
		return githubpolicy.ParseContentsWriteTarget(canary + "@" + pr.Base.Ref)
	}
	n := startNative(t, p)
	pairs := testGrants(t, canary, prefix+"/*")
	p.grants.replace(pairs)
	origin, checkout := "https://github.com/"+canary+".git", filepath.Join(n.dir, "canary")
	n.must(n.dir, n.git, "clone", origin, checkout)
	defaultOID := n.must(checkout, n.git, "rev-parse", "origin/main")
	n.must(checkout, n.git, "-c", "user.name=Gateway Canary", "-c", "user.email=gw-test-user@users.noreply.github.com",
		"commit", "--allow-empty", "-m", "canary proxy proof [skip ci]")
	headOID := n.must(checkout, n.git, "rev-parse", "HEAD")

	t.Cleanup(func() {
		// Owner-side cleanup remains available even if a test assertion
		// ends execution before the grant is restored.
		ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
		defer cancel()
		if num := prNumber.Load(); num != 0 {
			path := fmt.Sprintf("%s/pulls/%d", repoPath, num)
			var pr struct {
				State string `json:"state"`
			}
			if err := c.request(ctx, http.MethodGet, path, &pr); err != nil {
				t.Errorf("canary cleanup could not check pull request %d: %v", num, err)
			} else if pr.State == "open" {
				in := strings.NewReader(`{"state":"closed"}`)
				if err := c.requestBody(ctx, http.MethodPatch, path, in, nil); err != nil {
					t.Errorf("canary cleanup could not close pull request %d: %v", num, err)
				}
			}
		}
		for _, branch := range []string{head, base, forbiddenBranch} {
			ref := repoPath + "/git/refs/heads/" + branch
			err := c.request(ctx, http.MethodDelete, ref, nil)
			if err != nil && !errors.Is(err, upstreamStatus(404)) && !errors.Is(err, upstreamStatus(422)) {
				t.Errorf("canary cleanup failed for %s: %v", branch, err)
				continue
			}
			if err := c.request(ctx, http.MethodGet, repoPath+"/git/ref/heads/"+branch, nil); !errors.Is(err, upstreamStatus(404)) {
				t.Errorf("canary cleanup could not verify absence of %s: %v", branch, err)
				continue
			}
			t.Logf("canary cleanup verified %s absent", branch)
		}
	})

	p.grants.replace(nil)
	n.denied(n.dir, n.git, "403", "clone", origin, filepath.Join(n.dir, "refused"))
	n.denied(checkout, n.git, "403", "push", "origin", "HEAD:refs/heads/"+head)
	p.grants.replace(pairs)
	n.denied(checkout, n.git, "403", "push", "origin", "HEAD:refs/heads/"+forbiddenBranch)
	n.must(checkout, n.git, "push", "origin", defaultOID+":refs/heads/"+base)
	n.must(checkout, n.git, "-c", "http.postBuffer=1", "push", "origin", "HEAD:refs/heads/"+head)

	create := []string{"pr", "create", "-R", canary, "--base", base, "--head", head,
		"--title", "Gateway policy proxy proof", "--body", "Disposable canary pull request."}
	p.grants.replace(append(selectExcept(pairs, prWrite), require(prRead, p.repoTarget)))
	n.denied(checkout, n.gh, "missing grant", create...)
	p.grants.replace(pairs)
	prURL := n.must(checkout, n.gh, create...)
	_, numberText, ok := strings.Cut(prURL, "/pull/")
	pr, err := strconv.ParseInt(numberText, 10, 64)
	if !ok || err != nil || pr < 1 {
		t.Fatal("expected a canary pull request URL")
	}
	prNumber.Store(pr)

	merge := []string{"pr", "merge", numberText, "-R", canary, "--merge", "--match-head-commit", headOID}
	p.grants.replace(selectExcept(pairs, contentsWrite))
	n.denied(checkout, n.gh, "missing grant", merge...)
	p.grants.replace(pairs)
	n.must(checkout, n.gh, merge...)

	var proof struct {
		Merged bool `json:"merged"`
	}
	if err := c.request(t.Context(), http.MethodGet, repoPath+"/pulls/"+numberText, &proof); err != nil || !proof.Merged {
		t.Fatalf("verify canary merge: merged=%v error=%v", proof.Merged, err)
	}
	t.Logf("canary pull request %s verified merged", numberText)

	n.denied(checkout, n.gh, "unmapped GitHub operation", "api", "graphql",
		"-f", `query=mutation($id: ID!) { createPullRequest(input: {repositoryId: $id, headRefName:"other", baseRefName:"main", title:"blocked"}) { clientMutationId } }`,
		"-f", "id=R_ungranted")
	n.must(checkout, n.git, "push", "origin", ":refs/heads/"+head, ":refs/heads/"+base)
}

func selectExcept(pairs []grantval.Pair, permission string) []grantval.Pair {
	var remaining []grantval.Pair
	for _, pair := range pairs {
		if pair.Permission != permission {
			remaining = append(remaining, pair)
		}
	}
	return remaining
}
