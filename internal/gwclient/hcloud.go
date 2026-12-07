package gwclient

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/bearer"
	"github.com/rot256/agent-oidc-gateway/internal/hcloudproxy/hetznerpolicy"
)

const (
	EnvHCloudProject = "GW_HCLOUD_PROJECT"
	hcloudSelection  = "hcloud-project"
)

var (
	ErrHCloudUsage = errors.New("invalid Hetzner selection")
	ErrHCloudGrant = errors.New("no matching Hetzner grant; use \"gw request hcloud:read=PROJECT\" or \"gw request hetzner:storage:read=PROJECT\"")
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

func (s *GatewaySession) selectHCloudProject(ctx context.Context, project string) (string, error) {
	if project != "" {
		return project, nil
	}
	raw, err := readPrivateFileAt(s.Workspace.dirFD, hcloudSelection, 63)
	switch {
	case err == nil && hetznerpolicy.ValidHetznerProjectName(string(raw)):
		return string(raw), nil
	case !errors.Is(err, os.ErrNotExist):
		return "", errors.New("could not read Hetzner selection; set it again with \"gw use hcloud PROJECT\"")
	}
	caps, err := s.GetCapabilities(ctx)
	if err != nil {
		return "", err
	}
	matches := make(map[string]bool)
	for _, grant := range caps.LiveGrants {
		if !hetznerpolicy.IsPermission(grant.Permission) || (grant.ExpiresAt != nil && !s.now().Before(*grant.ExpiresAt)) {
			continue
		}
		pair, err := hetznerpolicy.ParsePair(grant.Permission, grant.Target, nil)
		if err != nil {
			return "", errors.New("invalid Hetzner grant in gateway response")
		}
		matches[pair.Target.Project] = true
	}
	var projects []string
	for project := range matches {
		projects = append(projects, project)
	}
	switch len(projects) {
	case 0:
		return "", ErrHCloudGrant
	case 1:
		return projects[0], nil
	default:
		slices.Sort(projects)
		return "", fmt.Errorf("%w: choose a project with \"gw use hcloud PROJECT\" (%s)", ErrHCloudUsage, strings.Join(projects, ", "))
	}
}

type hcloudBearer struct {
	Token     string    `json:"token"`
	ExpiresAt time.Time `json:"expires_at"`
}

func (s *GatewaySession) issueHCloudBearer(ctx context.Context, project string) (hcloudBearer, error) {
	var result hcloudBearer
	input := struct {
		Audience string `json:"audience"`
	}{Audience: "hetzner/" + project}
	if err := doJSONPost(ctx, s.HTTPClient, s.Endpoint.Origin.Canonical+"/gw/v1/bearers", "", input, &result); err != nil {
		var remote *RemoteAPIError
		if errors.As(err, &remote) {
			switch {
			case remote.Status == http.StatusForbidden && remote.Code == "grant_missing":
				return hcloudBearer{}, ErrHCloudGrant
			case remote.Status == http.StatusTooManyRequests && remote.Code == "bearer_limit":
				if remote.RetryAfter > 0 {
					return hcloudBearer{}, fmt.Errorf("live bearer limit reached; retry in %s", time.Duration(remote.RetryAfter)*time.Second)
				}
				return hcloudBearer{}, errors.New("live bearer limit reached; wait for a bearer to expire")
			}
		}
		return hcloudBearer{}, err
	}
	if !validHCloudBearer(result.Token) || !s.now().Before(result.ExpiresAt) {
		return hcloudBearer{}, errors.New("gateway returned an invalid or expired Hetzner bearer")
	}
	return result, nil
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
}

func PrepareHCloud(ctx context.Context, opts SessionOptions) (HCloudWiring, error) {
	getenv := defaultGetenv(opts.Getenv)
	project := getenv(EnvHCloudProject)
	if project != "" {
		if err := validateHCloudProject(project); err != nil {
			return HCloudWiring{}, err
		}
	}
	caBundle, err := hcloudCABundle(getenv)
	if err != nil {
		return HCloudWiring{}, err
	}

	opts.Mode = CallModeWrapper
	s, err := OpenGatewaySession(ctx, opts)
	if err != nil {
		return HCloudWiring{}, err
	}
	defer s.Close()
	project, err = s.selectHCloudProject(ctx, project)
	if err != nil {
		return HCloudWiring{}, err
	}
	var wiring HCloudWiring
	if caBundle != nil {
		wiring.caFile, err = s.Workspace.PutGeneratedConfig(s.generation().ID, "hcloud-ca", caBundle)
		if err != nil {
			return HCloudWiring{}, err
		}
	}

	result, err := s.issueHCloudBearer(ctx, project)
	if err != nil {
		return HCloudWiring{}, err
	}
	origin := s.Endpoint.Origin.Canonical
	wiring.cloudEndpoint = origin + "/hcloud/" + project + "/v1"
	wiring.storageEndpoint = origin + "/hetzner/" + project + "/v1"
	wiring.token = result.Token
	wiring.expiresAt = result.ExpiresAt
	return wiring, nil
}
