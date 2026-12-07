package gwclient

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/bearer"
	"github.com/rot256/agent-oidc-gateway/internal/hcloudproxy/hetznerpolicy"
)

const (
	EnvHCloudProject  = "GW_HCLOUD_PROJECT"
	hcloudSelection   = "hcloud-project"
	hcloudBearerRoute = "/gw/v1/bearers"
)

var (
	ErrHCloudUsage   = errors.New("invalid Hetzner selection")
	ErrHCloudGrant   = errors.New("no matching Hetzner grant")
	ErrHCloudOffline = errors.New("gateway settings for Hetzner are unavailable; enroll with \"gw init\" and set GW_CA_FILE")
)

func validateHCloudProject(project string) error {
	if !hetznerpolicy.ValidHetznerProjectName(project) {
		return fmt.Errorf("%w: use a project name of 1–63 lowercase letters, digits, dots, underscores or hyphens, beginning with a letter or digit", ErrHCloudUsage)
	}
	return nil
}

// SetHCloudSelection stores a workspace choice without contacting the gateway.
// An empty project clears the selection.
func SetHCloudSelection(ctx context.Context, opts SessionOptions, project string) error {
	if project != "" {
		if err := validateHCloudProject(project); err != nil {
			return err
		}
	}
	ws, err := DiscoverExisting(ctx, opts.Cwd, opts.Getenv)
	if err != nil {
		return err
	}
	defer ws.Close()
	lock, err := ws.LockExclusiveContext(ctx)
	if err != nil {
		return err
	}
	defer lock.Unlock()
	if project == "" {
		if err := syscall.Unlinkat(ws.dirFD, hcloudSelection); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return syscall.Fsync(ws.dirFD)
	}
	return writeFileAtomicAt(ws.dirFD, hcloudSelection, []byte(project))
}

func (w *Workspace) hcloudProject() (string, error) {
	raw, err := readPrivateFileAt(w.dirFD, hcloudSelection, 63)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return "", nil
	case err != nil:
		return "", err
	case !hetznerpolicy.ValidHetznerProjectName(string(raw)):
		return "", errors.New("could not read Hetzner selection; set it again with \"gw use hcloud PROJECT\"")
	default:
		return string(raw), nil
	}
}

func hcloudGrantMissing(project string) error {
	if project == "" {
		project = "PROJECT"
	}
	return fmt.Errorf("%w; use \"gw request hcloud:read=%s\" or \"gw request hetzner:storage:read=%s\"", ErrHCloudGrant, project, project)
}

func (s *GatewaySession) selectHCloudProject(ctx context.Context, project string) (string, [32]byte, error) {
	caps, err := s.GetCapabilities(ctx)
	if err != nil {
		return "", [32]byte{}, err
	}
	matches := make(map[string][]string)
	for _, grant := range caps.LiveGrants {
		if !hetznerpolicy.IsPermission(grant.Permission) || (grant.ExpiresAt != nil && !s.now().Before(*grant.ExpiresAt)) {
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
			return "", [32]byte{}, fmt.Errorf("%w: choose a project with \"gw use hcloud PROJECT\" (%s)", ErrHCloudUsage, strings.Join(projects, ", "))
		}
	}
	grants := matches[project]
	if len(grants) == 0 {
		return "", [32]byte{}, hcloudGrantMissing(project)
	}
	slices.Sort(grants)
	return project, sha256.Sum256([]byte(strings.Join(grants, "\n"))), nil
}

type hcloudBearer struct {
	ID        string    `json:"id"`
	Token     string    `json:"token"`
	ExpiresAt time.Time `json:"expires_at"`
}

func (s *GatewaySession) issueHCloudBearer(ctx context.Context, project string) (hcloudBearer, error) {
	var result hcloudBearer
	input := struct {
		Audience string `json:"audience"`
	}{Audience: "hetzner/" + project}
	if err := doJSONPost(ctx, s.HTTPClient, s.Endpoint.Origin.Canonical+hcloudBearerRoute, "", input, &result); err != nil {
		var remote *RemoteAPIError
		if errors.As(err, &remote) {
			switch {
			case remote.Status == http.StatusForbidden && remote.Code == "grant_missing":
				return hcloudBearer{}, hcloudGrantMissing(project)
			case remote.Status == http.StatusTooManyRequests && remote.Code == "bearer_limit":
				if remote.RetryAfter > 0 {
					return hcloudBearer{}, fmt.Errorf("live bearer limit reached; retry in %s", time.Duration(remote.RetryAfter)*time.Second)
				}
				return hcloudBearer{}, errors.New("live bearer limit reached; wait for a bearer to expire")
			}
		}
		s.deleteHCloudBearer(ctx, result.ID)
		return hcloudBearer{}, err
	}
	if !validHCloudBearerID(result.ID) || !validHCloudBearer(result.Token) || !s.now().Before(result.ExpiresAt) {
		s.deleteHCloudBearer(ctx, result.ID)
		return hcloudBearer{}, errors.New("gateway returned an invalid or expired Hetzner bearer")
	}
	return result, nil
}

func validHCloudBearerID(id string) bool {
	return len(id) == 64 && strings.Trim(id, "0123456789abcdef") == ""
}

// checkHCloudBearer uses the pinned mTLS connection and sends only the ID and
// audience. A transport or authorization error must stop the handoff.
func (s *GatewaySession) checkHCloudBearer(ctx context.Context, id, project string) (time.Time, bool, error) {
	var status struct {
		ExpiresAt time.Time `json:"expires_at"`
	}
	query := url.Values{"audience": {"hetzner/" + project}}
	endpoint := s.Endpoint.Origin.Canonical + hcloudBearerRoute + "/" + id + "?" + query.Encode()
	if err := doJSONRequest(ctx, s.HTTPClient, http.MethodGet, endpoint, "", nil, maxControlResponseBytes, &status); err != nil {
		var remote *RemoteAPIError
		if errors.As(err, &remote) && remote.Status == http.StatusNotFound && remote.Code == "bearer_not_found" {
			return time.Time{}, false, nil
		}
		return time.Time{}, false, fmt.Errorf("check cached Hetzner bearer: %w", err)
	}
	if status.ExpiresAt.IsZero() {
		return time.Time{}, false, errors.New("gateway returned no expiry for the cached Hetzner bearer")
	}
	return status.ExpiresAt, true, nil
}

func (s *GatewaySession) deleteHCloudBearer(ctx context.Context, id string) {
	if !validHCloudBearerID(id) {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, s.Endpoint.Origin.Canonical+hcloudBearerRoute+"/"+id, nil)
	if err == nil {
		if resp, err := s.HTTPClient.Do(req); err == nil {
			_ = resp.Body.Close()
		}
	}
}

func validHCloudBearer(token string) bool {
	if len(token) != bearer.HetznerLength || !strings.HasPrefix(token, bearer.HetznerPrefix) {
		return false
	}
	var raw [45]byte
	n, err := base64.RawURLEncoding.Strict().Decode(raw[:], []byte(token[len(bearer.HetznerPrefix):]))
	return err == nil && n == len(raw)
}

// HCloudWiring is the environment of a cloud/storage client using one fixed
// project bearer. Its zero value isolates hcloud without adding credentials.
type HCloudWiring struct {
	cloudEndpoint   string
	storageEndpoint string
	token           string
	caFile          string
	expiresAt       time.Time
	pending         *hcloudPending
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
	var caBundle []byte
	if getenv(EnvServiceCAFile) != "" {
		var err error
		caBundle, err = hcloudCABundle(getenv)
		if err != nil {
			return HCloudWiring{}, err
		}
	}

	opts.Mode = CallModeWrapper
	opts.checkWorkspace = func(w *Workspace) error {
		if project == "" {
			var err error
			project, err = w.hcloudProject()
			if err != nil {
				return err
			}
		}
		if _, err := w.CurrentGenerationID(); err != nil {
			return err
		}
		if getenv(EnvServiceCAFile) == "" {
			if project == "" {
				return ErrHCloudOffline
			}
			return hcloudCAUsage()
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
		if wiring.pending == nil {
			_ = s.Close()
		}
	}()
	project, grants, err := s.selectHCloudProject(ctx, project)
	if err != nil {
		return HCloudWiring{}, err
	}
	if caBundle != nil {
		wiring.caFile, err = s.Workspace.putGeneratedConfig(ctx, s.generation().ID, "hcloud-ca", caBundle, ConfigLimits{})
		if err != nil {
			return HCloudWiring{}, err
		}
	}

	result, pending, err := s.prepareHCloudBearer(ctx, project, hex.EncodeToString(grants[:]))
	if err != nil {
		return HCloudWiring{}, err
	}
	origin := s.Endpoint.Origin.Canonical
	wiring.cloudEndpoint = origin + "/hcloud/" + project + "/v1"
	wiring.storageEndpoint = origin + "/hetzner/" + project + "/v1"
	wiring.token = result.Token
	wiring.expiresAt = result.ExpiresAt
	wiring.pending = pending
	return wiring, nil
}
