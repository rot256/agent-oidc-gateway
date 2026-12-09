package gwclient

import (
	"bytes"
	"context"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"strings"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	capabilitiesCacheFilename      = "capabilities.json"
	capabilitiesCacheSchemaVersion = 3
	maxCapabilitiesCacheBytes      = 8 << 10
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

// CachedSigningConfig holds the gateway's advertised SSH signing public key
// cached in the active workspace generation so `gw git` can configure
// transient signing routing locally without contacting the gateway. An empty
// PublicKey records that the gateway had no signing key configured; `gw git`
// still routes signing to `gw` in enrolled workspaces. Commit identity is
// never cached because `gw git` never injects user.name or user.email.
type CachedSigningConfig struct {
	PublicKey string `json:"public_key,omitempty"`
}

type capabilitiesCacheRecord struct {
	Version  int                  `json:"version"`
	Services EnabledServices      `json:"services"`
	Signing  *CachedSigningConfig `json:"signing"`
}

type strictCapabilitiesCacheServices struct {
	AWS    *bool `json:"aws"`
	SSH    *bool `json:"ssh"`
	HCloud *bool `json:"hcloud"`
	Git    *bool `json:"git"`
	GH     *bool `json:"gh"`
}

type strictCachedSigningConfig struct {
	PublicKey *string `json:"public_key"`
}

type strictCapabilitiesCacheRecord struct {
	Version  *int                             `json:"version"`
	Services *strictCapabilitiesCacheServices `json:"services"`
	Signing  *strictCachedSigningConfig       `json:"signing"`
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

// SigningConfigFromCapabilities extracts normalized SSH signing routing
// metadata from an authenticated GET /gw/v1/capabilities response. An empty
// SigningPublicKey returns an empty CachedSigningConfig. A non-empty key that
// fails to parse or validate returns *InvalidGatewaySigningKeyError.
func SigningConfigFromCapabilities(caps CapabilitiesResponse) (CachedSigningConfig, error) {
	if caps.SigningPublicKey == "" {
		return CachedSigningConfig{}, nil
	}
	pub, err := parseValidatedSigningPublicKey([]byte(caps.SigningPublicKey))
	if err != nil {
		return CachedSigningConfig{}, &InvalidGatewaySigningKeyError{Cause: err}
	}
	return CachedSigningConfig{
		PublicKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))),
	}, nil
}

func marshalCapabilitiesCache(services EnabledServices, signing CachedSigningConfig) ([]byte, error) {
	rec := capabilitiesCacheRecord{
		Version:  capabilitiesCacheSchemaVersion,
		Services: services,
		Signing:  &signing,
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}

func (w *Workspace) capabilitiesCacheMatchesLocked(genID string, wantRaw []byte) bool {
	if err := validateGenerationID(genID); err != nil {
		return false
	}
	genFD, err := w.openGenerationDir(genID)
	if err != nil {
		return false
	}
	defer syscall.Close(genFD)

	existing, err := readPrivateFileAt(genFD, capabilitiesCacheFilename, maxCapabilitiesCacheBytes)
	return err == nil && bytes.Equal(existing, wantRaw)
}

func (w *Workspace) saveCapabilitiesCacheRawLocked(genID string, raw []byte) error {
	if err := validateGenerationID(genID); err != nil {
		return err
	}
	genFD, err := w.openGenerationDir(genID)
	if err != nil {
		return err
	}
	defer syscall.Close(genFD)

	if existing, rerr := readPrivateFileAt(genFD, capabilitiesCacheFilename, maxCapabilitiesCacheBytes); rerr == nil && bytes.Equal(existing, raw) {
		return nil
	}
	return writeFileAtomicAt(genFD, capabilitiesCacheFilename, raw)
}

func (w *Workspace) saveCapabilitiesCacheLocked(genID string, services EnabledServices, signing CachedSigningConfig) error {
	raw, err := marshalCapabilitiesCache(services, signing)
	if err != nil {
		return err
	}
	return w.saveCapabilitiesCacheRawLocked(genID, raw)
}

// syncCapabilitiesWorkspaceState checks under a single shared workspace lock
// whether either enrollment_expires_at or capabilities.json needs updating,
// acquiring a single exclusive workspace lock only when a write is required.
func (s *GatewaySession) syncCapabilitiesWorkspaceState(ctx context.Context, caps CapabilitiesResponse) {
	gen := s.generation()
	if s == nil || s.Workspace == nil || gen == nil {
		return
	}
	wantExp := caps.EnrollmentExpiresAt.UTC()
	hasExp := !wantExp.IsZero()
	var wantCacheRaw []byte
	signingCfg, cacheMarshalErr := SigningConfigFromCapabilities(caps)
	if cacheMarshalErr == nil {
		wantCacheRaw, cacheMarshalErr = marshalCapabilitiesCache(
			ServicesFromCapabilities(caps),
			signingCfg,
		)
	}

	shLock, err := s.Workspace.LockSharedContext(ctx)
	if err != nil {
		return
	}
	curID, curErr := s.Workspace.CurrentGenerationID()
	needExpWrite := false
	needCacheWrite := false
	if curErr == nil && curID == gen.ID {
		if hasExp {
			fresh, lErr := s.Workspace.loadGenerationFilesLocked(curID)
			if lErr != nil || !fresh.EnrollmentExpiresAt.Equal(wantExp) {
				needExpWrite = true
			}
		}
		if cacheMarshalErr == nil && !s.Workspace.capabilitiesCacheMatchesLocked(curID, wantCacheRaw) {
			needCacheWrite = true
		}
	}
	_ = shLock.Unlock()
	if curErr != nil || curID != gen.ID || (!needExpWrite && !needCacheWrite) {
		return
	}

	exLock, err := s.Workspace.LockExclusiveContext(ctx)
	if err != nil {
		return
	}
	defer exLock.Unlock()

	curID, err = s.Workspace.CurrentGenerationID()
	if err != nil || curID != gen.ID {
		return
	}
	if needExpWrite && hasExp {
		_ = s.updateEnrollmentExpiresAtLocked(curID, wantExp)
	}
	if needCacheWrite && cacheMarshalErr == nil {
		_ = s.Workspace.saveCapabilitiesCacheRawLocked(curID, wantCacheRaw)
	}
}

// CacheCapabilitiesBestEffort fetches GET /gw/v1/capabilities for an enrolled
// workspace and caches the enabled services and signing routing metadata
// without emitting warnings or failing enrollment when the capabilities route
// is unavailable.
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

type decodedCapabilitiesCache struct {
	services EnabledServices
	signing  CachedSigningConfig
}

func decodeCapabilitiesCache(raw []byte) (decodedCapabilitiesCache, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return decodedCapabilitiesCache{}, false
	}
	var rec strictCapabilitiesCacheRecord
	if err := jsonv2.Unmarshal(trimmed, &rec, jsonv2.RejectUnknownMembers(true)); err != nil {
		return decodedCapabilitiesCache{}, false
	}
	if rec.Version == nil || *rec.Version != capabilitiesCacheSchemaVersion ||
		rec.Services == nil ||
		rec.Services.AWS == nil || rec.Services.SSH == nil || rec.Services.HCloud == nil ||
		rec.Services.Git == nil || rec.Services.GH == nil ||
		rec.Signing == nil {
		return decodedCapabilitiesCache{}, false
	}
	out := decodedCapabilitiesCache{
		services: EnabledServices{
			AWS:    *rec.Services.AWS,
			SSH:    *rec.Services.SSH,
			HCloud: *rec.Services.HCloud,
			Git:    *rec.Services.Git,
			GH:     *rec.Services.GH,
		},
	}
	if rec.Signing.PublicKey == nil {
		out.signing = CachedSigningConfig{}
		return out, true
	}
	pub, err := parseValidatedSigningPublicKey([]byte(*rec.Signing.PublicKey))
	if err != nil {
		return decodedCapabilitiesCache{}, false
	}
	out.signing = CachedSigningConfig{
		PublicKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))),
	}
	return out, true
}

func (w *Workspace) loadCapabilitiesCacheLocked(genID string) (decodedCapabilitiesCache, bool) {
	if err := validateGenerationID(genID); err != nil {
		return decodedCapabilitiesCache{}, false
	}
	genFD, err := w.openGenerationDir(genID)
	if err != nil {
		return decodedCapabilitiesCache{}, false
	}
	defer syscall.Close(genFD)

	raw, err := readPrivateFileAt(genFD, capabilitiesCacheFilename, maxCapabilitiesCacheBytes)
	if err != nil {
		return decodedCapabilitiesCache{}, false
	}
	return decodeCapabilitiesCache(raw)
}

func (w *Workspace) loadCachedSigningConfigLocked(genID string) (CachedSigningConfig, bool) {
	decoded, ok := w.loadCapabilitiesCacheLocked(genID)
	if !ok {
		return CachedSigningConfig{}, false
	}
	return decoded.signing, true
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
	decoded, ok := ws.loadCapabilitiesCacheLocked(genID)
	if !ok {
		return EnabledServices{}, false
	}
	return decoded.services, true
}
