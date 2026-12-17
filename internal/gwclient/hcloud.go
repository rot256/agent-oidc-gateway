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
	"github.com/rot256/agent-oidc-gateway/internal/localproxy"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
)

const (
	EnvHCloudProject = "BX_HCLOUD_PROJECT"
)

var (
	ErrHCloudUsage   = errors.New("invalid Hetzner selection")
	ErrHCloudGrant   = errors.New("no matching Hetzner grant")
	ErrHCloudOffline = errors.New("could not load Hetzner settings from Baxter; enroll with \"bx init\" and set BX_CA_FILE")
)

// HCloudLocalCommand recognizes exact top-level local hcloud invocations that
// never require Baxter credentials. It never rewrites arguments.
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

// hcloudReads are the permissions a missing Hetzner grant names: the
// read-only grant of each API gw hcloud reaches (Cloud and Storage Box).
var hcloudReads = []string{hetznerpolicy.PermHCloudRead, hetznerpolicy.PermHetznerStorageRead}

func (p HetznerProjectCapability) refuses(permission string) bool {
	return slices.Contains(p.RefusedPermissions, permission)
}

// allowsAny reports whether policy allows the agent some grant on the
// project: a permission on the whole project or a narrower grant.
func (p HetznerProjectCapability) allowsAny() bool {
	return len(p.AllowedGrants) > 0 ||
		slices.ContainsFunc(hetznerpolicy.ProjectPermissions(), func(perm string) bool { return !p.refuses(perm) })
}

// hcloudGrantMissing says what to do without a Hetzner grant on project
// (empty when none was selected), given the configured projects from the
// capabilities listing: the gw add commands for the read permissions
// policy allows, what it allows instead when it refuses both, to ask the
// human when it allows nothing on the project, and the projects to choose
// from when none was selected.
func hcloudGrantMissing(project string, projects []HetznerProjectCapability) error {
	if project == "" {
		var allowed []string
		for _, p := range projects {
			if p.allowsAny() {
				allowed = append(allowed, p.Name)
			}
		}
		switch {
		case len(projects) == 0:
			return safeSentinel(ErrHCloudGrant, "; Baxter policy allows no Hetzner grant, or no Hetzner projects are configured")
		case len(allowed) == 0:
			return safeSentinel(ErrHCloudGrant, "; Baxter policy does not allow a Hetzner grant: ask the human")
		case len(allowed) > 1:
			return safeSentinel(ErrHCloudGrant, "; set BX_HCLOUD_PROJECT to one of the projects "+
				EscapeDisplayName(strings.Join(allowed, ", "))+" to see the grant to add")
		}
		project = allowed[0]
	}
	if i := slices.IndexFunc(projects, func(p HetznerProjectCapability) bool { return p.Name == project }); i >= 0 {
		return safeSentinel(ErrHCloudGrant, "; "+hcloudProjectAdvice(projects[i]))
	}
	return safeSentinel(ErrHCloudGrant, "; Baxter policy does not allow a Hetzner grant on "+EscapeDisplayName(project)+": ask the human")
}

// hcloudProjectAdvice says what to do without a grant on the project p:
// the gw add command for each read permission policy allows, naming a
// refused one; when it refuses both, the grants it allows on the project
// (with their gw add commands where the target is exact); to ask the human
// when it allows none.
func hcloudProjectAdvice(p HetznerProjectCapability) string {
	name := EscapeDisplayName(p.Name)
	var add, refused []string
	for _, perm := range hcloudReads {
		if p.refuses(perm) {
			refused = append(refused, perm)
		} else {
			add = append(add, hcloudAddHint(perm, p.Name))
		}
	}
	if len(add) > 0 {
		msg := strings.Join(add, " or ")
		if len(refused) > 0 {
			msg += " (Baxter policy refuses " + strings.Join(refused, ", ") + " on " + name + ")"
		}
		return msg
	}
	var allowed []string
	for _, perm := range hetznerpolicy.ProjectPermissions() {
		if !p.refuses(perm) {
			allowed = append(allowed, EscapeDisplayName(perm+"="+p.Name)+" ("+hcloudAddHint(perm, p.Name)+")")
		}
	}
	for _, grant := range p.AllowedGrants {
		entry := EscapeDisplayName(grant)
		if perm, target, _ := strings.Cut(grant, "="); !strings.ContainsAny(target, "*<") {
			entry += " (" + hcloudAddHint(perm, target) + ")"
		}
		allowed = append(allowed, entry)
	}
	if len(allowed) == 0 {
		return "Baxter policy does not allow a Hetzner grant on " + name + ": ask the human"
	}
	return "Baxter policy refuses " + strings.Join(hcloudReads, " and ") + " on " + name + "; it allows " + strings.Join(allowed, ", ")
}

func hcloudAddHint(permission, target string) string {
	return grantval.FormatRequestHint([]grantval.HintPair{{Permission: permission, Target: target}})
}

func matchHCloudProject(project string, grants []RequestPairResult, projects []HetznerProjectCapability, now time.Time) (string, error) {
	matches := make(map[string]struct{})
	for _, p := range projects {
		if len(p.Standing) != 0 {
			matches[p.Name] = struct{}{}
		}
	}
	for _, grant := range grants {
		if !hetznerpolicy.IsPermission(grant.Permission) || (grant.ExpiresAt != nil && !now.Before(*grant.ExpiresAt)) {
			continue
		}
		pair, err := hetznerpolicy.ParsePair(grant.Permission, grant.Target, nil)
		if err != nil {
			return "", errors.New("invalid Hetzner grant in Baxter response")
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
			return "", safeSentinel(ErrHCloudUsage, fmt.Sprintf(": set BX_HCLOUD_PROJECT (%s)", strings.Join(projects, ", ")))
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
func (relay *ToolRelay) PrepareHCloud(ctx context.Context, opts SessionOptions) (HCloudWiring, error) {
	getenv := defaultGetenv(opts.Getenv)
	project := getenv(EnvHCloudProject)
	if project != "" {
		if err := validateHCloudProject(project); err != nil {
			return HCloudWiring{}, err
		}
	}
	opts.Mode = CallModeWrapper
	opts.nativeWhenNotEnrolled = project == ""
	opts.checkWorkspace = func(w *Workspace) error {
		if _, err := w.CurrentGenerationID(); err != nil {
			return err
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
	localOrigin, err := relay.start(ctx, s, caBundle)
	if err != nil {
		return HCloudWiring{}, err
	}
	wiring := newHCloudWiring(localOrigin, project, localproxy.ChildCAPath)
	if err := wiring.prepareBearer(ctx, s, relay, project, caps.HetznerProjects); err != nil {
		return HCloudWiring{}, err
	}
	if err := s.Workspace.verifyPathMatchesOpenFDLocked(); err != nil {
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

func (w *HCloudWiring) prepareBearer(ctx context.Context, s *GatewaySession, relay *ToolRelay, project string, projects []HetznerProjectCapability) error {
	result, err := s.acquireFixedBearer(ctx, fixedBearerRequest{
		audience: "hetzner/" + project, prefix: bearer.HetznerPrefix,
		missingGrant: func([]GrantNeed) error { return hcloudGrantMissing(project, projects) },
	})
	if err != nil {
		return err
	}
	w.token = relay.bind(result.Token, "/hcloud/"+project+"/v1", "/hetzner/"+project+"/v1")
	w.expiresAt = result.ExpiresAt
	return nil
}
