package hetznerpolicy

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/grants/grantval"
)

// CatalogProjects maps the configured projects to their reserved scope
// label keys for grant target validation.
func CatalogProjects(c HetznerConfig) map[string][]string {
	out := make(map[string][]string, len(c.Projects))
	for projName, project := range c.Projects {
		out[projName] = slices.Clone(project.ScopeLabelKeys)
	}
	return out
}

// SecretName is the secret name a project's grant token is issued and
// recorded under: "hetzner:<project>".
func SecretName(project string) string {
	return "hetzner:" + project
}

// CloudEndpoint is the Hetzner Cloud API proxy endpoint prefix of
// project: "/hcloud/<project>/v1".
func CloudEndpoint(project string) string {
	return "/hcloud/" + project + "/v1"
}

// StorageEndpoint is the Hetzner API (Storage Boxes) proxy endpoint prefix
// of project: "/hetzner/<project>/v1".
func StorageEndpoint(project string) string {
	return "/hetzner/" + project + "/v1"
}

// TokenSpec is one grant token to issue for a project: the project and the
// comma-separated proxy endpoint prefixes the token is bound to.
type TokenSpec struct {
	Project     string
	Destination string
}

// TokenSpecs groups Hetzner pairs by project and returns one
// (project, endpoint) tuple per distinct project in deterministic order.
// Pairs that are not Hetzner pairs or name no project are skipped. The
// destination is "/hcloud/<project>/v1" for hcloud:* pairs only,
// "/hetzner/<project>/v1" for hetzner:storage:* pairs only, and both,
// comma-joined, for a mix. It runs under the credservice core lock, so it
// must stay pure.
func TokenSpecs(pairs []grantval.Pair) []TokenSpec {
	type apiFlags struct {
		cloud   bool
		hetzner bool
	}
	byProject := make(map[string]apiFlags)
	var projects []string
	for _, p := range pairs {
		if !IsPermission(p.Permission) || p.Target.Project == "" {
			continue
		}
		fl, exists := byProject[p.Target.Project]
		if !exists {
			projects = append(projects, p.Target.Project)
		}
		if strings.HasPrefix(p.Permission, storagePermissionPrefix) {
			fl.hetzner = true
		} else {
			fl.cloud = true
		}
		byProject[p.Target.Project] = fl
	}
	if len(projects) == 0 {
		return nil
	}
	slices.Sort(projects)
	out := make([]TokenSpec, 0, len(projects))
	for _, proj := range projects {
		fl := byProject[proj]
		dest := CloudEndpoint(proj)
		switch {
		case fl.cloud && fl.hetzner:
			dest = CloudEndpoint(proj) + "," + StorageEndpoint(proj)
		case fl.hetzner:
			dest = StorageEndpoint(proj)
		}
		out = append(out, TokenSpec{
			Project:     proj,
			Destination: dest,
		})
	}
	return out
}

// WidePair returns the wider Hetzner pair whose grant covers p: the
// project-wide write pair for a read or labeled write pair, the
// project-wide dangerous pair for a labeled dangerous pair (and the same
// for storage), and the zone-wide hcloud:dns pair for a record pair. It is
// false for any other pair. It runs under the credservice core lock, so it
// must stay pure.
func WidePair(p grantval.Pair) (grantval.Pair, bool) {
	if p.Target.Project == "" {
		return grantval.Pair{}, false
	}
	if p.Target.Kind == grantval.TargetHCloudDNS && p.Permission == PermHCloudDNS && p.Target.RecordName != "" {
		return grantval.Pair{
			Permission: PermHCloudDNS,
			Target:     grantval.Target{Kind: grantval.TargetHCloudDNS, Project: p.Target.Project, Zone: p.Target.Zone},
		}, true
	}
	if p.Target.Kind != grantval.TargetHetznerProject {
		return grantval.Pair{}, false
	}
	project := grantval.Target{Kind: grantval.TargetHetznerProject, Project: p.Target.Project}
	switch p.Permission {
	case PermHCloudRead:
		return grantval.Pair{Permission: PermHCloudWrite, Target: project}, true
	case PermHCloudWrite:
		if p.Target.HasLabel {
			return grantval.Pair{Permission: PermHCloudWrite, Target: project}, true
		}
	case PermHCloudDangerous:
		if p.Target.HasLabel {
			return grantval.Pair{Permission: PermHCloudDangerous, Target: project}, true
		}
	case PermHetznerStorageRead:
		return grantval.Pair{Permission: PermHetznerStorageWrite, Target: project}, true
	case PermHetznerStorageWrite:
		if p.Target.HasLabel {
			return grantval.Pair{Permission: PermHetznerStorageWrite, Target: project}, true
		}
	case PermHetznerStorageDangerous:
		if p.Target.HasLabel {
			return grantval.Pair{Permission: PermHetznerStorageDangerous, Target: project}, true
		}
	}
	return grantval.Pair{}, false
}

// HetznerAuthResult holds the authorized project token and grant pairs for one
// policy-proxied Hetzner API request. TokenValue is populated only on success.
// Ctx is cancelled when this token is invalidated. Done tracks the backing
// of a single-grant bearer.
type HetznerAuthResult struct {
	SessionID      string
	GrantID        string
	Project        string
	TokenValue     string
	AgentLabelKeys []string
	Pairs          []grantval.Pair
	ScopeLabelKeys []string
	// DispatchTimeout bounds the wait for upstream response headers while the
	// project mutation lock is held; zero means the proxy default.
	DispatchTimeout time.Duration
	ExpiresAt       time.Time
	Ctx             context.Context
	Done            <-chan struct{}
	// ConfirmUse returns the selected grants' contexts and their effective deadline.
	ConfirmUse func(ctx context.Context, used []grantval.Pair) ([]context.Context, time.Time, bool)
	// FinishUse rechecks the selected grants before disclosure, records
	// accepted use, and returns the resulting effective deadline.
	FinishUse func(ctx context.Context, accepted bool) (time.Time, bool)
}

// AppendProjectPairs appends the Hetzner pairs of pairs that name project
// to dst and returns the extended slice.
func AppendProjectPairs(dst, pairs []grantval.Pair, project string) []grantval.Pair {
	for _, p := range pairs {
		if IsPermission(p.Permission) && p.Target.Project == project {
			dst = append(dst, p)
		}
	}
	return dst
}

// AuthorizeProject fills res with the project configuration and the grant's
// pairs for that project. It returns false and leaves res unchanged if the
// project, pairs, or label scopes do not match the configuration. It runs
// under the credservice core lock, so it must stay pure.
func AuthorizeProject(c HetznerConfig, project string, grantPairs []grantval.Pair, res *HetznerAuthResult) bool {
	projCfg, ok := c.Projects[project]
	if !ok {
		return false
	}
	pairs := AppendProjectPairs(nil, grantPairs, project)
	if len(pairs) == 0 {
		return false
	}
	for _, pair := range pairs {
		if pair.Target.HasLabel && !slices.Contains(projCfg.ScopeLabelKeys, pair.Target.LabelKey) {
			return false
		}
	}
	res.TokenValue = projCfg.Token
	res.AgentLabelKeys = append([]string(nil), projCfg.AgentLabelKeys...)
	res.ScopeLabelKeys = slices.Clone(projCfg.ScopeLabelKeys)
	res.Pairs = pairs
	res.DispatchTimeout = time.Duration(c.DispatchTimeout)
	return true
}
