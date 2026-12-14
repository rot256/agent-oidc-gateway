package ghproxy

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strings"

	"github.com/rot256/agent-oidc-gateway/internal/gitgw"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/grants/grantval"
)

const (
	contentsRead  = githubpolicy.PermContentsRead
	contentsWrite = githubpolicy.PermContentsWrite
	issuesRead    = githubpolicy.PermIssuesRead
	actionsRead   = githubpolicy.PermActionsRead
	prRead        = githubpolicy.PermPullRequestsRead
	prWrite       = githubpolicy.PermPullRequestsWrite
)

var restReads = []struct {
	path *regexp.Regexp
	op   string
	perm string
}{
	{regexp.MustCompile("^$"), "rest.repo", contentsRead},
	{regexp.MustCompile("^/issues(/[1-9][0-9]*)?$"), "rest.issue", issuesRead},
	{regexp.MustCompile("^/pulls(/[1-9][0-9]*)?$"), "rest.pr", prRead},
	{regexp.MustCompile("^/actions/(runs(/[1-9][0-9]*|/[1-9][0-9]*/(jobs|attempts/[1-9][0-9]*/jobs))?|workflows(/[1-9][0-9]*)?|jobs/[1-9][0-9]*)$"), "rest.actions", actionsRead},
	{regexp.MustCompile("^/releases(/[1-9][0-9]*|/latest|/tags/[-._a-zA-Z0-9]+)?$"), "rest.release", contentsRead},
}

func rest(r *http.Request) (string, []grantval.Pair, error) {
	if r.Method != http.MethodGet || r.URL.RawPath != "" || r.ContentLength != 0 {
		return "", nil, errUnmapped
	}
	path, ok := strings.CutPrefix(r.URL.Path, "/repos/")
	if !ok {
		return "", nil, errUnmapped
	}
	parts := strings.SplitN(path, "/", 3)
	if len(parts) < 2 {
		return "", nil, errInvalid
	}
	target, err := githubpolicy.ParseRepoTarget(parts[0] + "/" + parts[1])
	if err != nil {
		return "", nil, errInvalid
	}
	subpath := ""
	if len(parts) == 3 {
		subpath = "/" + parts[2]
	}
	for _, route := range restReads {
		if route.path.MatchString(subpath) {
			return route.op, []grantval.Pair{require(route.perm, target)}, nil
		}
	}
	return "", nil, errUnmapped
}

func gitRequest(r *http.Request, held []grantval.Pair) (string, []grantval.Pair, error) {
	if r.URL.RawPath != "" {
		return "", nil, errUnmapped
	}
	path := strings.Split(strings.TrimPrefix(r.URL.Path, "/"), "/")
	if (len(path) != 3 && len(path) != 4) || !strings.HasSuffix(path[1], ".git") {
		return "", nil, errUnmapped
	}
	repo, err := githubpolicy.ParseRepoTarget(path[0] + "/" + strings.TrimSuffix(path[1], ".git"))
	if err != nil {
		return "", nil, errInvalid
	}
	if len(path) == 4 {
		if r.Method != http.MethodGet || r.ContentLength != 0 || path[2] != "info" || path[3] != "refs" {
			return "", nil, errUnmapped
		}
		switch r.URL.RawQuery {
		case "service=git-upload-pack":
			return "git.fetch.advertise", []grantval.Pair{require(contentsRead, repo)}, nil
		case "service=git-receive-pack":
			return "git.push.advertise", nil, allowAdvertisement(repo, held)
		default:
			return "", nil, errUnmapped
		}
	}
	switch {
	case r.Method == http.MethodPost && r.URL.RawQuery == "" &&
		path[2] == "git-upload-pack" && r.Header.Get("Content-Type") == "application/x-git-upload-pack-request":
		return "git.fetch", []grantval.Pair{require(contentsRead, repo)}, nil
	case r.Method == http.MethodPost && r.URL.RawQuery == "" &&
		path[2] == "git-receive-pack" && r.Header.Get("Content-Type") == "application/x-git-receive-pack-request":
		return "git.push", nil, checkPush(r, repo, held)
	default:
		return "", nil, errUnmapped
	}
}

func allowAdvertisement(repo grantval.Target, held []grantval.Pair) error {
	for _, pair := range held {
		if pair.Permission == contentsWrite && pair.Target.Owner == repo.Owner && pair.Target.Repo == repo.Repo {
			return nil
		}
	}
	repo.Kind, repo.Branch = grantval.TargetRepoBranch, "*"
	return missingGrant{require(contentsWrite, repo)}
}

func checkPush(r *http.Request, repo grantval.Target, held []grantval.Pair) error {
	if err := allowAdvertisement(repo, held); err != nil {
		return err
	}
	if r.Header.Get("Content-Encoding") != "" || r.Body == nil {
		return errInvalid
	}
	// For large HTTP pushes git first authenticates with an empty packet.
	if r.ContentLength == 4 {
		var probe [4]byte
		if _, err := io.ReadFull(r.Body, probe[:]); err == nil && string(probe[:]) == "0000" {
			r.Body = structReadCloser{Reader: bytes.NewReader(probe[:]), Closer: r.Body}
			return nil
		}
		return errInvalid
	}
	raw, targets, err := gitgw.ReadPushTargets(r.Body)
	if errors.Is(err, gitgw.ErrPushCommandListTooLarge) {
		return errTooLarge
	}
	if err != nil {
		return errInvalid
	}
	var required []grantval.Pair
	for _, target := range targets {
		target.Owner, target.Repo = repo.Owner, repo.Repo
		required = append(required, require(contentsWrite, target))
	}
	if err := authorize(held, required); err != nil {
		return err
	}
	r.Body = structReadCloser{Reader: io.MultiReader(bytes.NewReader(raw), r.Body), Closer: r.Body}
	return nil
}
