package gitpolicy_test

import (
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/rot256/agent-oidc-gateway/internal/gitgw/gitpolicy"
)

func TestLimitsConfigDefaultsClampingAndValidation(t *testing.T) {
	var zero gitpolicy.LimitsConfig
	if err := gitpolicy.ValidateLimits(zero); err != nil {
		t.Fatalf("ValidateLimits(zero): %v", err)
	}
	if got := zero.EffectiveMirrorDisk(); got != int64(gitpolicy.DefaultMirrorDisk) {
		t.Fatalf("default MirrorDisk = %d, want %d", got, gitpolicy.DefaultMirrorDisk)
	}
	if got := zero.EffectiveMirrorRepoDisk(); got != int64(gitpolicy.DefaultMirrorRepoDisk) {
		t.Fatalf("default MirrorRepoDisk = %d, want %d", got, gitpolicy.DefaultMirrorRepoDisk)
	}
	if got := zero.EffectiveMaxPackSize(); got != int64(gitpolicy.DefaultMaxPackSize) {
		t.Fatalf("default MaxPackSize = %d, want %d", got, gitpolicy.DefaultMaxPackSize)
	}

	// Small outer budget clamps derived defaults automatically.
	var small gitpolicy.LimitsConfig
	if err := yaml.Unmarshal([]byte("mirror_disk: 64MiB\n"), &small); err != nil {
		t.Fatalf("unmarshal small: %v", err)
	}
	if err := gitpolicy.ValidateLimits(small); err != nil {
		t.Fatalf("ValidateLimits(small): %v", err)
	}
	const want64MiB = 64 << 20
	if small.EffectiveMirrorDisk() != want64MiB || small.EffectiveMirrorRepoDisk() != want64MiB || small.EffectiveMaxPackSize() != want64MiB {
		t.Fatalf("small clamped budgets = (%d, %d, %d), want all %d",
			small.EffectiveMirrorDisk(), small.EffectiveMirrorRepoDisk(), small.EffectiveMaxPackSize(), want64MiB)
	}

	// Explicit inverted hierarchy is rejected.
	for _, tc := range []struct {
		name string
		raw  string
		want string
	}{
		{
			name: "repo_exceeds_total",
			raw:  "mirror_disk: 100MiB\nmirror_repo_disk: 200MiB\n",
			want: "limits.mirror_repo_disk must not exceed limits.mirror_disk",
		},
		{
			name: "pack_exceeds_repo",
			raw:  "mirror_disk: 500MiB\nmirror_repo_disk: 64MiB\nmax_pack_size: 128MiB\n",
			want: "limits.max_pack_size must not exceed limits.mirror_repo_disk",
		},
		{
			name: "zero_value_rejected",
			raw:  "mirror_disk: 0\n",
			want: "byte size must be positive",
		},
		{
			name: "negative_rejected",
			raw:  "max_pack_size: -10MiB\n",
			want: "invalid byte size",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var cfg gitpolicy.LimitsConfig
			err := yaml.Unmarshal([]byte(tc.raw), &cfg)
			if err == nil {
				err = gitpolicy.ValidateLimits(cfg)
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want substring %q", err, tc.want)
			}
		})
	}
}
