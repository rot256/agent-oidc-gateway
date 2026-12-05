package gitpolicy

import (
	"errors"

	"github.com/rot256/agent-oidc-gateway/internal/config/cfgval"
)

// LimitsConfig defines operational resource limits.
type LimitsConfig struct {
	MirrorDisk cfgval.ByteSize `yaml:"mirror_disk"`
}

// ValidateLimits checks the `limits` section: the mirror disk budget is
// required.
func ValidateLimits(l LimitsConfig) error {
	if l.MirrorDisk == 0 {
		return errors.New("config: limits.mirror_disk is required")
	}
	return nil
}
