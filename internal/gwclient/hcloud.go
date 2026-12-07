package gwclient

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/bearer"
	"github.com/rot256/agent-oidc-gateway/internal/hcloudproxy/hetznerpolicy"
)

const (
	EnvHCloudProject = "GW_HCLOUD_PROJECT"
)

var (
	ErrHCloudUsage   = errors.New("invalid Hetzner selection")
	ErrHCloudGrant   = errors.New("no matching Hetzner grant")
	ErrHCloudOffline = errors.New("gateway settings for Hetzner are unavailable; enroll with \"gw init\" and set GW_CA_FILE")
)

// HCloudLocalCommand recognizes native help and local commands whose
// invocation does not require the service. It never rewrites arguments.
func HCloudLocalCommand(args []string) bool {
	if len(args) == 0 {
		return true
	}
	seenCommand := false
	for i := 0; i < len(args); i++ {
		flag, value, hasValue := strings.Cut(args[i], "=")
		switch flag {
		case "--":
			return false
		case "--help", "-h", "--version":
			if !hasValue || value == "true" {
				return true
			}
		case "--config", "--context", "--debug-file", "--endpoint", "--hetzner-endpoint", "--http-timeout", "--poll-interval":
			if !hasValue {
				i++ // These native flags take a value in the next argument.
			}
		default:
			if seenCommand || strings.HasPrefix(flag, "-") {
				continue
			}
			seenCommand = true
			switch flag {
			case "version", "help", "completion", "context", "config":
				return true
			}
		}
	}
	return false
}

func validateHCloudProject(project string) error {
	if !hetznerpolicy.ValidHetznerProjectName(project) {
		return fmt.Errorf("%w: use a project name of 1–63 lowercase letters, digits, dots, underscores or hyphens, beginning with a letter or digit", ErrHCloudUsage)
	}
	return nil
}

func hcloudGrantMissing(project string) error {
	if project == "" {
		project = "PROJECT"
	}
	return fmt.Errorf("%w; use \"gw request hcloud:read=%s\" or \"gw request hetzner:storage:read=%s\"", ErrHCloudGrant, project, project)
}

func matchHCloudProject(project string, grants []RequestPairResult, now time.Time) (string, [32]byte, error) {
	matches := make(map[string][]string)
	for _, grant := range grants {
		if !hetznerpolicy.IsPermission(grant.Permission) || (grant.ExpiresAt != nil && !now.Before(*grant.ExpiresAt)) {
			continue
		}
		pair, err := hetznerpolicy.ParsePair(grant.Permission, grant.Target, nil)
		if err != nil {
			return "", [32]byte{}, errors.New("invalid Hetzner grant in gateway response")
		}
		matches[pair.Target.Project] = append(matches[pair.Target.Project], grant.GrantID)
	}
	if project == "" {
		switch len(matches) {
		case 1:
			for name := range matches {
				project = name
			}
		case 0:
			return "", [32]byte{}, hcloudGrantMissing("")
		default:
			projects := make([]string, 0, len(matches))
			for name := range matches {
				projects = append(projects, name)
			}
			slices.Sort(projects)
			return "", [32]byte{}, fmt.Errorf("%w: set GW_HCLOUD_PROJECT (%s)", ErrHCloudUsage, strings.Join(projects, ", "))
		}
	}
	grantIDs := matches[project]
	if len(grantIDs) == 0 {
		return "", [32]byte{}, hcloudGrantMissing(project)
	}
	slices.Sort(grantIDs)
	return project, sha256.Sum256([]byte(strings.Join(grantIDs, "\n"))), nil
}

// HCloudWiring is the environment of a cloud/storage client using one fixed
// project bearer. Its zero value isolates hcloud without adding credentials.
type HCloudWiring struct {
	cloudEndpoint   string
	storageEndpoint string
	token           string
	caFile          string
	expiresAt       time.Time
	pending         *fixedBearerBatch
	ownedSession    *GatewaySession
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
	project, grants, err := matchHCloudProject(project, caps.LiveGrants, s.now())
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
	wiring = newHCloudWiring(s.Endpoint.Origin.Canonical, project, caFile)
	batch, err := s.openFixedBearerBatch(ctx)
	if err != nil {
		return HCloudWiring{}, err
	}
	if err := wiring.prepareBearer(ctx, batch, project, grants); err != nil {
		batch.finish(ctx, false)
		return HCloudWiring{}, err
	}
	if err := batch.stage(); err != nil {
		batch.finish(ctx, false)
		return HCloudWiring{}, err
	}
	wiring.pending = batch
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

func (w *HCloudWiring) prepareBearer(ctx context.Context, batch *fixedBearerBatch, project string, grants [32]byte) error {
	result, err := batch.get(ctx, fixedBearerRequest{
		audience: "hetzner/" + project, prefix: bearer.HetznerPrefix,
		grants: hex.EncodeToString(grants[:]), missingGrant: hcloudGrantMissing(project),
	})
	if err != nil {
		return err
	}
	w.token = result.Token
	w.expiresAt = result.ExpiresAt
	return nil
}

// FinishHandoff releases newly minted bearers if publication or exec fails.
func (w *HCloudWiring) FinishHandoff(ctx context.Context, delivered bool) {
	w.pending.finish(ctx, delivered)
	w.pending = nil
	_ = w.ownedSession.Close()
	w.ownedSession = nil
}
