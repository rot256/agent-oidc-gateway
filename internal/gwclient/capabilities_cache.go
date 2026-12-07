package gwclient

import (
	"bytes"
	"context"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"strings"
	"syscall"
	"time"
)

const (
	capabilitiesCacheFilename      = "capabilities.json"
	capabilitiesCacheSchemaVersion = 1
	maxCapabilitiesCacheBytes      = 4 << 10
	cachedServicesReadTimeout      = 500 * time.Millisecond
	bestEffortCapsCacheTimeout     = 5 * time.Second
)

// EnabledServices records which wrapped tool services the gateway has enabled
// according to the most recent authenticated capabilities response for the
// workspace's active generation.
type EnabledServices struct {
	AWS    bool `json:"aws"`
	SSH    bool `json:"ssh"`
	HCloud bool `json:"hcloud"`
	Git    bool `json:"git"`
	GH     bool `json:"gh"`
}

type capabilitiesCacheRecord struct {
	Version  int             `json:"version"`
	Services EnabledServices `json:"services"`
}

type strictCapabilitiesCacheServices struct {
	AWS    *bool `json:"aws"`
	SSH    *bool `json:"ssh"`
	HCloud *bool `json:"hcloud"`
	Git    *bool `json:"git"`
	GH     *bool `json:"gh"`
}

type strictCapabilitiesCacheRecord struct {
	Version  *int                             `json:"version"`
	Services *strictCapabilitiesCacheServices `json:"services"`
}

func hasPermissionPrefix(perms []PermissionCapability, prefix string) bool {
	for _, p := range perms {
		if strings.HasPrefix(p.Permission, prefix) {
			return true
		}
	}
	return false
}

// ServicesFromCapabilities derives which gw tool wrappers are enabled on the
// gateway from an authenticated GET /gw/v1/capabilities response.
func ServicesFromCapabilities(caps CapabilitiesResponse) EnabledServices {
	sshEnabled := caps.SSHCertificateLifetime != "" ||
		(caps.Agent != nil && caps.Agent.SSHHost != "" && caps.Agent.SSHPort > 0)
	ghEnabled := caps.GitHubScope != "" ||
		len(caps.RepoPolicies) > 0 ||
		hasPermissionPrefix(caps.Permissions, "github:")
	gitEnabled := sshEnabled &&
		(ghEnabled || caps.SigningPublicKey != "" || caps.CommitIdentity != nil)
	awsEnabled := len(caps.AWSTemplates) > 0 ||
		hasPermissionPrefix(caps.Permissions, "aws:")
	hcloudEnabled := len(caps.HetznerProjects) > 0
	return EnabledServices{
		AWS:    awsEnabled,
		SSH:    sshEnabled,
		HCloud: hcloudEnabled,
		Git:    gitEnabled,
		GH:     ghEnabled,
	}
}

func (w *Workspace) saveCapabilitiesCacheLocked(genID string, services EnabledServices) error {
	if err := validateGenerationID(genID); err != nil {
		return err
	}
	genFD, err := w.openGenerationDir(genID)
	if err != nil {
		return err
	}
	defer syscall.Close(genFD)

	rec := capabilitiesCacheRecord{
		Version:  capabilitiesCacheSchemaVersion,
		Services: services,
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	raw = append(raw, '\n')

	if existing, rerr := readPrivateFileAt(genFD, capabilitiesCacheFilename, maxCapabilitiesCacheBytes); rerr == nil && bytes.Equal(existing, raw) {
		return nil
	}
	return writeFileAtomicAt(genFD, capabilitiesCacheFilename, raw)
}

func (s *GatewaySession) saveCapabilitiesCacheContext(ctx context.Context, caps CapabilitiesResponse) error {
	gen := s.generation()
	if s == nil || s.Workspace == nil || gen == nil {
		return nil
	}
	lock, err := s.Workspace.LockExclusiveContext(ctx)
	if err != nil {
		return err
	}
	defer lock.Unlock()

	curID, err := s.Workspace.CurrentGenerationID()
	if err != nil || curID != gen.ID {
		return err
	}
	return s.Workspace.saveCapabilitiesCacheLocked(curID, ServicesFromCapabilities(caps))
}

// CacheCapabilitiesBestEffort fetches GET /gw/v1/capabilities for an enrolled
// workspace and caches the enabled services without emitting warnings or
// failing enrollment when the capabilities route is unavailable.
func CacheCapabilitiesBestEffort(ctx context.Context, cwd string, getenv GetenvFunc, nowFn func() time.Time) {
	if ctx == nil {
		ctx = context.Background()
	}
	probeCtx, cancel := context.WithTimeout(ctx, bestEffortCapsCacheTimeout)
	defer cancel()

	sess, err := OpenGatewaySession(probeCtx, SessionOptions{
		Cwd:    cwd,
		Mode:   CallModeWrapper,
		Getenv: getenv,
		Now:    nowFn,
	})
	if err != nil {
		return
	}
	defer sess.Close()
	_, _ = sess.GetCapabilities(probeCtx)
}

// LoadCachedServices reads the cached service-enablement snapshot from the
// current workspace generation without contacting the network or modifying
// disk. It returns (services, true) when a valid cache is present for the
// active generation, or (zero, false) when no workspace, enrollment, or cache
// is available.
func LoadCachedServices(ctx context.Context, cwd string, getenv GetenvFunc) (EnabledServices, bool) {
	if ctx == nil {
		ctx = context.Background()
	}
	readCtx, cancel := context.WithTimeout(ctx, cachedServicesReadTimeout)
	defer cancel()

	ws, err := DiscoverExisting(readCtx, cwd, getenv)
	if err != nil {
		return EnabledServices{}, false
	}
	defer ws.Close()

	lock, err := ws.LockSharedContext(readCtx)
	if err != nil {
		return EnabledServices{}, false
	}
	defer lock.Unlock()

	genID, err := ws.CurrentGenerationID()
	if err != nil {
		return EnabledServices{}, false
	}
	genFD, err := ws.openGenerationDir(genID)
	if err != nil {
		return EnabledServices{}, false
	}
	defer syscall.Close(genFD)

	raw, err := readPrivateFileAt(genFD, capabilitiesCacheFilename, maxCapabilitiesCacheBytes)
	if err != nil {
		return EnabledServices{}, false
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return EnabledServices{}, false
	}
	var rec strictCapabilitiesCacheRecord
	if err := jsonv2.Unmarshal(trimmed, &rec, jsonv2.RejectUnknownMembers(true)); err != nil {
		return EnabledServices{}, false
	}
	if rec.Version == nil || *rec.Version != capabilitiesCacheSchemaVersion || rec.Services == nil ||
		rec.Services.AWS == nil || rec.Services.SSH == nil || rec.Services.HCloud == nil ||
		rec.Services.Git == nil || rec.Services.GH == nil {
		return EnabledServices{}, false
	}
	return EnabledServices{
		AWS:    *rec.Services.AWS,
		SSH:    *rec.Services.SSH,
		HCloud: *rec.Services.HCloud,
		Git:    *rec.Services.Git,
		GH:     *rec.Services.GH,
	}, true
}
