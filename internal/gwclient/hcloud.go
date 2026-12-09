package gwclient

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/bearer"
	"github.com/rot256/agent-oidc-gateway/internal/hcloudproxy/hetznerpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
)

const (
	EnvHCloudProject = "GW_HCLOUD_PROJECT"
)

var (
	ErrHCloudUsage   = errors.New("invalid Hetzner selection")
	ErrHCloudGrant   = errors.New("no matching Hetzner grant")
	ErrHCloudOffline = errors.New("gateway settings for Hetzner are unavailable; enroll with \"gw init\" and set GW_CA_FILE")
)

// HCloudLocalCommand recognizes exact top-level local hcloud invocations that
// never require gateway credentials. It never rewrites arguments.
func HCloudLocalCommand(args []string) bool {
	if len(args) == 0 {
		return true
	}
	if len(args) == 1 && (args[0] == "-h" || args[0] == "--help") {
		return true
	}
	switch args[0] {
	case "version", "help", "completion", "context", "config":
		return true
	}
	return false
}

func validateHCloudProject(project string) error {
	if !hetznerpolicy.ValidHetznerProjectName(project) {
		return safeSentinel(ErrHCloudUsage, ": use a project name of 1–63 lowercase letters, digits, dots, underscores or hyphens, beginning with a letter or digit")
	}
	return nil
}

func hcloudGrantMissing(project string) error {
	if project == "" {
		project = "PROJECT"
	}
	return safeSentinel(ErrHCloudGrant, fmt.Sprintf("; use \"gw add hcloud:read=%s\" or \"gw add hetzner:storage:read=%s\"", project, project))
}

func matchHCloudProject(project string, grants []RequestPairResult, now time.Time) (string, error) {
	matches := make(map[string]struct{})
	for _, grant := range grants {
		if !hetznerpolicy.IsPermission(grant.Permission) || (grant.ExpiresAt != nil && !now.Before(*grant.ExpiresAt)) {
			continue
		}
		pair, err := hetznerpolicy.ParsePair(grant.Permission, grant.Target, nil)
		if err != nil {
			return "", errors.New("invalid Hetzner grant in gateway response")
		}
		matches[pair.Target.Project] = struct{}{}
	}
	if project == "" {
		switch len(matches) {
		case 1:
			for name := range matches {
				project = name
			}
		case 0:
			return "", hcloudGrantMissing("")
		default:
			projects := make([]string, 0, len(matches))
			for name := range matches {
				projects = append(projects, name)
			}
			slices.Sort(projects)
			return "", safeSentinel(ErrHCloudUsage, fmt.Sprintf(": set GW_HCLOUD_PROJECT (%s)", strings.Join(projects, ", ")))
		}
	}
	if _, ok := matches[project]; !ok {
		return "", hcloudGrantMissing(project)
	}
	return project, nil
}

// HCloudWiring is the environment of a cloud/storage client using one fixed
// project bearer. Its zero value isolates hcloud without adding credentials.
type HCloudWiring struct {
	cloudEndpoint   string
	storageEndpoint string
	token           secret.String
	caFile          string
	expiresAt       time.Time
	caCleanup       func()
	pending         *mintedBearers
	ownedSession    *GatewaySession
}

// HasHandoff reports whether this wiring holds per-run resources (minted
// bearer, temp CA file, or session) that must be cleaned up after the child
// finishes.
func (w HCloudWiring) HasHandoff() bool {
	return w.pending != nil || w.ownedSession != nil || w.caCleanup != nil
}

// PrepareHCloud acquires a project bearer and the matching environment. Call
// FinishHandoff when publication or launch returns to release its resources.
func PrepareHCloud(ctx context.Context, opts SessionOptions) (HCloudWiring, error) {
	getenv := defaultGetenv(opts.Getenv)
	project := getenv(EnvHCloudProject)
	if project != "" {
		if err := validateHCloudProject(project); err != nil {
			return HCloudWiring{}, err
		}
	}
	opts.Mode = CallModeWrapper
	opts.checkWorkspace = func(w *Workspace) error {
		if _, err := w.CurrentGenerationID(); err != nil {
			return err
		}
		if getenv(EnvServiceCAFile) == "" && project == "" {
			return ErrHCloudOffline
		}
		return nil
	}
	s, err := OpenGatewaySession(ctx, opts)
	if err != nil {
		if project == "" && (errors.Is(err, ErrWorkspaceNotFound) || errors.Is(err, ErrNotEnrolled)) {
			return HCloudWiring{}, ErrHCloudOffline
		}
		return HCloudWiring{}, err
	}
	var wiring HCloudWiring
	defer func() {
		if wiring.ownedSession == nil {
			_ = s.Close()
		}
	}()
	caps, err := s.GetCapabilities(ctx)
	if err != nil {
		return HCloudWiring{}, err
	}
	project, err = matchHCloudProject(project, caps.LiveGrants, s.now())
	if err != nil {
		return HCloudWiring{}, err
	}
	caBundle, err := serviceCABundle(getenv)
	if err != nil {
		return HCloudWiring{}, err
	}
	caFile, caCleanup, err := publishServiceCA(caBundle)
	if err != nil {
		return HCloudWiring{}, err
	}
	wiring = newHCloudWiring(s.Endpoint.Origin.Canonical, project, caFile)
	minted := &mintedBearers{session: s}
	if err := wiring.prepareBearer(ctx, minted, project); err != nil {
		minted.release(ctx)
		if caCleanup != nil {
			caCleanup()
		}
		return HCloudWiring{}, err
	}
	wiring.caCleanup = caCleanup
	wiring.pending = minted
	wiring.ownedSession = s
	return wiring, nil
}

func newHCloudWiring(origin, project, caFile string) HCloudWiring {
	return HCloudWiring{
		cloudEndpoint:   origin + "/hcloud/" + project + "/v1",
		storageEndpoint: origin + "/hetzner/" + project + "/v1",
		caFile:          caFile,
	}
}

func (w *HCloudWiring) prepareBearer(ctx context.Context, minted *mintedBearers, project string) error {
	result, err := minted.issue(ctx, fixedBearerRequest{
		audience: "hetzner/" + project, prefix: bearer.HetznerPrefix,
		missingGrant: hcloudGrantMissing(project),
	})
	if err != nil {
		return err
	}
	w.token = result.Token
	w.expiresAt = result.ExpiresAt
	return nil
}

// FinishHandoff releases newly minted bearers and per-run temp files if not
// delivered (or after a child finishes) and closes the backing session.
func (w *HCloudWiring) FinishHandoff(ctx context.Context, delivered bool) {
	if !delivered {
		w.pending.release(ctx)
		if w.caCleanup != nil {
			w.caCleanup()
		}
	}
	w.pending = nil
	w.caCleanup = nil
	_ = w.ownedSession.Close()
	w.ownedSession = nil
}
