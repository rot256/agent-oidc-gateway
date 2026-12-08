package gitpolicy

import (
	"errors"
	"math"

	"github.com/rot256/agent-oidc-gateway/internal/config/cfgval"
)

const (
	// DefaultMirrorDisk is the default aggregate disk budget across all bare Git mirrors.
	DefaultMirrorDisk cfgval.ByteSize = 10 << 30 // 10 GiB
	// DefaultMirrorRepoDisk is the default disk budget for a single bare Git mirror.
	DefaultMirrorRepoDisk cfgval.ByteSize = 2 << 30 // 2 GiB
	// DefaultMaxPackSize is the default maximum incoming push pack size.
	DefaultMaxPackSize cfgval.ByteSize = 256 << 20 // 256 MiB
)

// LimitsConfig configures the Git mirror disk and incoming pack-size budgets.
// Omitted fields fall back to DefaultMirrorDisk, DefaultMirrorRepoDisk, and
// DefaultMaxPackSize (clamped to never exceed an explicit outer budget).
type LimitsConfig struct {
	MirrorDisk     cfgval.ByteSize `yaml:"mirror_disk,omitempty"`
	MirrorRepoDisk cfgval.ByteSize `yaml:"mirror_repo_disk,omitempty"`
	MaxPackSize    cfgval.ByteSize `yaml:"max_pack_size,omitempty"`
}

func clampInt64(v cfgval.ByteSize) int64 {
	if uint64(v) > math.MaxInt64 {
		return math.MaxInt64
	}
	return int64(v)
}

// EffectiveMirrorDisk returns the aggregate bare mirror byte budget.
func (l LimitsConfig) EffectiveMirrorDisk() int64 {
	if l.MirrorDisk > 0 {
		return clampInt64(l.MirrorDisk)
	}
	return int64(DefaultMirrorDisk)
}

// EffectiveMirrorRepoDisk returns the per-repository bare mirror byte budget,
// clamped to EffectiveMirrorDisk.
func (l LimitsConfig) EffectiveMirrorRepoDisk() int64 {
	total := l.EffectiveMirrorDisk()
	if l.MirrorRepoDisk > 0 {
		return min(clampInt64(l.MirrorRepoDisk), total)
	}
	return min(int64(DefaultMirrorRepoDisk), total)
}

// EffectiveMaxPackSize returns the incoming push pack byte limit, clamped to
// EffectiveMirrorRepoDisk.
func (l LimitsConfig) EffectiveMaxPackSize() int64 {
	repo := l.EffectiveMirrorRepoDisk()
	if l.MaxPackSize > 0 {
		return min(clampInt64(l.MaxPackSize), repo)
	}
	return min(int64(DefaultMaxPackSize), repo)
}

// ValidateLimits checks the `limits` section.
func ValidateLimits(l LimitsConfig) error {
	if uint64(l.MirrorDisk) > math.MaxInt64 {
		return errors.New("config: limits.mirror_disk exceeds maximum supported size")
	}
	if uint64(l.MirrorRepoDisk) > math.MaxInt64 {
		return errors.New("config: limits.mirror_repo_disk exceeds maximum supported size")
	}
	if uint64(l.MaxPackSize) > math.MaxInt64 {
		return errors.New("config: limits.max_pack_size exceeds maximum supported size")
	}
	total := l.EffectiveMirrorDisk()
	if l.MirrorRepoDisk > 0 && int64(l.MirrorRepoDisk) > total {
		return errors.New("config: limits.mirror_repo_disk must not exceed limits.mirror_disk")
	}
	repo := l.EffectiveMirrorRepoDisk()
	if l.MaxPackSize > 0 && int64(l.MaxPackSize) > repo {
		return errors.New("config: limits.max_pack_size must not exceed limits.mirror_repo_disk")
	}
	return nil
}
