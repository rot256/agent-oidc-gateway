package gwclient

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/bearer"
	"github.com/rot256/agent-oidc-gateway/internal/grants/grantval"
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

// hcloudGrantMissing says what to do without a Hetzner grant on project
// (empty when none was selected), given the configured projects from the
// capabilities listing: the gw add commands for a project policy allows,
// to ask the human for one it refuses, and the projects to choose from
// when none was selected.
func hcloudGrantMissing(project string, projects []HetznerProjectCapability) error {
	if project == "" {
		var allowed []string
		for _, p := range projects {
			if !p.Refused {
				allowed = append(allowed, p.Name)
			}
		}
		switch {
		case len(projects) == 0:
			return safeSentinel(ErrHCloudGrant, "; the gateway has no Hetzner projects configured")
		case len(allowed) == 0:
			return safeSentinel(ErrHCloudGrant, "; gateway policy does not allow a Hetzner grant: ask the human")
		case len(allowed) > 1:
			return safeSentinel(ErrHCloudGrant, "; add hcloud:read or hetzner:storage:read on one of the projects "+
				EscapeDisplayName(strings.Join(allowed, ", ")))
		}
		project = allowed[0]
	} else if slices.ContainsFunc(projects, func(p HetznerProjectCapability) bool { return p.Refused && p.Name == project }) {
		return safeSentinel(ErrHCloudGrant, "; gateway policy does not allow a Hetzner grant on "+EscapeDisplayName(project)+": ask the human")
	}
	return safeSentinel(ErrHCloudGrant, "; "+grantval.FormatRequestHint([]grantval.HintPair{{Permission: hetznerpolicy.PermHCloudRead, Target: project}})+
		" or "+grantval.FormatRequestHint([]grantval.HintPair{{Permission: hetznerpolicy.PermHetznerStorageRead, Target: project}}))
}

func matchHCloudProject(project string, grants []RequestPairResult, projects []HetznerProjectCapability, now time.Time) (string, error) {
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
			return "", hcloudGrantMissing("", projects)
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
		return "", hcloudGrantMissing(project, projects)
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
}

// PrepareHCloud acquires a project bearer and the matching environment.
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
	defer func() { _ = s.Close() }()
	caps, err := s.GetCapabilities(ctx)
	if err != nil {
		return HCloudWiring{}, err
	}
	project, err = matchHCloudProject(project, caps.LiveGrants, caps.HetznerProjects, s.now())
	if err != nil {
		return HCloudWiring{}, err
	}
	caBundle, err := serviceCABundle(getenv)
	if err != nil {
		return HCloudWiring{}, err
	}
	caFile, err := s.publishServiceCA(ctx, caBundle)
	if err != nil {
		return HCloudWiring{}, err
	}
	wiring := newHCloudWiring(s.Endpoint.Origin.Canonical, project, caFile)
	if err := wiring.prepareBearer(ctx, s, project, caps.HetznerProjects); err != nil {
		return HCloudWiring{}, err
	}
	return wiring, nil
}

func newHCloudWiring(origin, project, caFile string) HCloudWiring {
	return HCloudWiring{
		cloudEndpoint:   origin + "/hcloud/" + project + "/v1",
		storageEndpoint: origin + "/hetzner/" + project + "/v1",
		caFile:          caFile,
	}
}

func (w *HCloudWiring) prepareBearer(ctx context.Context, s *GatewaySession, project string, projects []HetznerProjectCapability) error {
	result, err := s.acquireFixedBearer(ctx, fixedBearerRequest{
		audience: "hetzner/" + project, prefix: bearer.HetznerPrefix,
		missingGrant: func([]GrantNeed) error { return hcloudGrantMissing(project, projects) },
	})
	if err != nil {
		return err
	}
	w.token = result.Token
	w.expiresAt = result.ExpiresAt
	return nil
}
