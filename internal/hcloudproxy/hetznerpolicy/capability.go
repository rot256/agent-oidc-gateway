package hetznerpolicy

import (
	"cmp"
	"slices"

	"github.com/rot256/agent-oidc-gateway/internal/grants/grantval"
)

// PermissionCapabilities describes the hcloud:* and hetzner:storage:*
// permissions for the capabilities permission list, in listing order. Each
// call returns a new slice.
func PermissionCapabilities() []grantval.PermissionCapability {
	return []grantval.PermissionCapability{
		{
			Permission:   PermHCloudRead,
			Description:  "Read-only access to all Hetzner Cloud API resources in a configured project",
			TargetFormat: "<project>",
			TargetKind:   grantval.CapabilityTargetKindRequired,
			TargetSyntax: "<project>",
		},
		{
			Permission:   PermHCloudWrite,
			Description:  "Read, create, modify, delete, and run non-dangerous actions on Hetzner Cloud resources in a project (optionally limited to resources carrying <label>=<value>)",
			TargetFormat: "<project> or <project>[<label>=<value>]",
			TargetKind:   grantval.CapabilityTargetKindRequired,
			TargetSyntax: "<project>",
			TargetNote:   "<project> or <project>[<label>=<value>]",
		},
		{
			Permission:   PermHCloudDangerous,
			Description:  "Run dangerous Hetzner Cloud actions (root password reset, console, rescue, ISO attach, rebuild, disk image creation, backup deletion, protection changes, Robot vSwitch binding, zone create/delete, zonefile import; credentials and snapshots created outlive the grant)",
			TargetFormat: "<project> or <project>[<label>=<value>]",
			TargetKind:   grantval.CapabilityTargetKindRequired,
			TargetSyntax: "<project>",
			TargetNote:   "<project> or <project>[<label>=<value>]",
		},
		{
			Permission:   PermHCloudDNS,
			Description:  "Manage Hetzner Cloud DNS zones and RRSets limited to a zone or a single record name inside it",
			TargetFormat: "<project>/<zone> or <project>/<zone>/<record-name>",
			TargetKind:   grantval.CapabilityTargetKindRequired,
			TargetSyntax: "<project>/<zone>",
			TargetNote:   "<project>/<zone> or <project>/<zone>/<record-name>",
		},
		{
			Permission:   PermHetznerStorageRead,
			Description:  "Read-only access to Storage Boxes, snapshots, subaccounts, and folders on api.hetzner.com",
			TargetFormat: "<project>",
			TargetKind:   grantval.CapabilityTargetKindRequired,
			TargetSyntax: "<project>",
		},
		{
			Permission:   PermHetznerStorageWrite,
			Description:  "Read, modify, delete, and run non-dangerous actions on Storage Boxes, snapshots, and subaccounts (optionally limited by Storage Box label)",
			TargetFormat: "<project> or <project>[<label>=<value>]",
			TargetKind:   grantval.CapabilityTargetKindRequired,
			TargetSyntax: "<project>",
			TargetNote:   "<project> or <project>[<label>=<value>]",
		},
		{
			Permission:   PermHetznerStorageDangerous,
			Description:  "Create Storage Boxes and subaccounts or run dangerous actions (password resets, access settings, home directory changes, snapshot rollback, protection changes; file-access credentials created outlive the grant)",
			TargetFormat: "<project> or <project>[<label>=<value>]",
			TargetKind:   grantval.CapabilityTargetKindRequired,
			TargetSyntax: "<project>",
			TargetNote:   "<project> or <project>[<label>=<value>]",
		},
	}
}

// Usage returns the pair usage string for a Hetzner permission, or "" if
// permission is not a Hetzner permission.
func Usage(permission string) string {
	switch permission {
	case PermHCloudRead, PermHetznerStorageRead:
		return permission + "=<project>"
	case PermHCloudWrite, PermHCloudDangerous, PermHetznerStorageWrite, PermHetznerStorageDangerous:
		return permission + "=<project> or " + permission + "=<project>[<label>=<value>]"
	case PermHCloudDNS:
		return permission + "=<project>/<zone> or " + permission + "=<project>/<zone>/<record-name>"
	default:
		return ""
	}
}

// HetznerProjectCapability describes a configured Hetzner project without its token.
type HetznerProjectCapability struct {
	Name           string   `json:"name"`
	Description    string   `json:"description,omitempty"`
	AgentLabelKeys []string `json:"agent_label_keys,omitempty"`
	ScopeLabelKeys []string `json:"scope_label_keys,omitempty"`
	// RefusedPermissions lists, in ProjectPermissions order, the
	// permissions policy refuses the agent on the whole project (target
	// <project>).
	RefusedPermissions []string `json:"refused_permissions,omitempty"`
	// AllowedGrants lists, sorted, the narrower grants policy allows on
	// the project as permission=target: label-restricted targets and DNS
	// zones or records. A target may hold the rule's patterns ('*') or
	// <zone> where the rule allows any zone.
	AllowedGrants []string `json:"allowed_grants,omitempty"`
	// Standing lists the standing access on the project as gw add pairs
	// (permission=target): usable without a request or grant (§5.1a).
	Standing []string `json:"standing,omitempty"`
}

// ProjectPermissions returns the Hetzner permissions whose target can be a
// whole project, in listing order; hcloud:dns always names a zone.
func ProjectPermissions() []string {
	return []string{
		PermHCloudRead, PermHCloudWrite, PermHCloudDangerous,
		PermHetznerStorageRead, PermHetznerStorageWrite, PermHetznerStorageDangerous,
	}
}

// Capabilities describes the configured projects for the capabilities
// listing, sorted by name, with sorted copies of their label keys.
func Capabilities(projects map[string]HetznerProjectConfig) []HetznerProjectCapability {
	hetznerProjects := make([]HetznerProjectCapability, 0, len(projects))
	for name, proj := range projects {
		agentKeys, scopeKeys := slices.Clone(proj.AgentLabelKeys), slices.Clone(proj.ScopeLabelKeys)
		slices.Sort(agentKeys)
		slices.Sort(scopeKeys)
		hetznerProjects = append(hetznerProjects, HetznerProjectCapability{
			Name:           name,
			Description:    proj.Description,
			AgentLabelKeys: agentKeys,
			ScopeLabelKeys: scopeKeys,
		})
	}
	slices.SortFunc(hetznerProjects, func(a, b HetznerProjectCapability) int {
		return cmp.Compare(a.Name, b.Name)
	})
	return hetznerProjects
}
