package gwclient

import (
	"strings"
	"testing"
)

func TestIsReservedAliasToken(t *testing.T) {
	for _, wantTrue := range []string{
		"gw.invalid",
		"GW.INVALID.",
		"git@gw.invalid",
		"other@gw.invalid",
		"git@gw.invalid:o/r.git",
		"ssh://git@gw.invalid/o/r.git",
		"ssh://git@gw.invalid:2222/o/r.git",
		"https://gw.invalid/o/r.git",
	} {
		if !isReservedAliasToken(wantTrue) {
			t.Errorf("isReservedAliasToken(%q) = false, want true", wantTrue)
		}
	}
	for _, wantFalse := range []string{
		"",
		"github.com",
		"git@github.com",
		"git@github.com:o/r.git",
		"ssh://git@example.com/o/r.git",
		"not-gw.invalid",
	} {
		if isReservedAliasToken(wantFalse) {
			t.Errorf("isReservedAliasToken(%q) = true, want false", wantFalse)
		}
	}
}

func TestIsOwnGitSSHCommand(t *testing.T) {
	for _, wantTrue := range []string{
		"'/usr/local/bin/gw' --gw-ssh",
		"'/tmp/dir '\"'\"'with'\"'\"' spaces/gw' --gw-ssh",
		"/usr/local/bin/gw --gw-ssh",
	} {
		if !isOwnGitSSHCommand(wantTrue) {
			t.Errorf("isOwnGitSSHCommand(%q) = false, want true", wantTrue)
		}
	}
	for _, wantFalse := range []string{
		"",
		"ssh -i /tmp/key",
		"/usr/bin/ssh",
		"'/usr/local/bin/gw' ssh",
	} {
		if isOwnGitSSHCommand(wantFalse) {
			t.Errorf("isOwnGitSSHCommand(%q) = true, want false", wantFalse)
		}
	}
}

func TestValidateGitShimPath(t *testing.T) {
	// Spaces and apostrophes are supported.
	okPath := "/tmp/my 'work' space/bin/gw"
	if err := validateGitShimPath(okPath); err != nil {
		t.Fatalf("validateGitShimPath(%q) = %v, want nil", okPath, err)
	}
	// Control characters and relative paths are rejected.
	for _, bad := range []string{"/tmp/bad\npath/gw", "/tmp/bad\x07path/gw", "relative/gw"} {
		if err := validateGitShimPath(bad); err == nil {
			t.Errorf("validateGitShimPath(%q) = nil, want error", bad)
		}
	}
}

func TestAppendGitConfigEnvPreservesCallerEntries(t *testing.T) {
	base := []string{
		"PATH=/usr/bin:/bin",
		"GIT_CONFIG_COUNT=1",
		"GIT_CONFIG_KEY_0=user.name",
		"GIT_CONFIG_VALUE_0=Caller",
	}
	out, err := AppendGitConfigEnv(base, []GitConfigEntry{
		{Key: "url.ssh://git@gw.invalid/.insteadOf", Value: "https://github.com/"},
	})
	if err != nil {
		t.Fatalf("AppendGitConfigEnv: %v", err)
	}
	gotCount, _ := lookupEnvSlice(out, "GIT_CONFIG_COUNT")
	gotK0, _ := lookupEnvSlice(out, "GIT_CONFIG_KEY_0")
	gotV0, _ := lookupEnvSlice(out, "GIT_CONFIG_VALUE_0")
	gotK1, _ := lookupEnvSlice(out, "GIT_CONFIG_KEY_1")
	gotV1, _ := lookupEnvSlice(out, "GIT_CONFIG_VALUE_1")
	if gotCount != "2" || gotK0 != "user.name" || gotV0 != "Caller" ||
		gotK1 != "url.ssh://git@gw.invalid/.insteadOf" || gotV1 != "https://github.com/" {
		t.Fatalf("unexpected env: %v", out)
	}

	for _, tc := range []struct {
		raw  string
		want int
	}{
		{"", 0},
		{"0", 0},
		{" 0", 0},
		{"\t1", 1},
		{"\n\v\f\r 2", 2},
		{"+0", 0},
		{" +1", 1},
		{"-0", 0},
		{" -00", 0},
		{"01", 1},
		{"08", 8},
	} {
		got, err := parseGitConfigCount(tc.raw)
		if err != nil || got != tc.want {
			t.Errorf("parseGitConfigCount(%q) = (%d, %v), want (%d, nil)", tc.raw, got, err, tc.want)
		}
	}

	for _, bad := range []string{
		"notanumber",
		"   ",
		"0 ",
		" 1 ",
		"+",
		"-",
		"-1",
		"0x1",
		"1k",
		"2147483648",
		"99999999999999999999999999",
	} {
		if _, err := AppendGitConfigEnv([]string{"GIT_CONFIG_COUNT=" + bad}, []GitConfigEntry{{Key: "a.b", Value: "1"}}); err == nil || !strings.Contains(err.Error(), "GIT_CONFIG_COUNT") {
			t.Errorf("AppendGitConfigEnv(%q) = %v, want error", bad, err)
		}
	}
	if _, err := AppendGitConfigEnv([]string{"GIT_CONFIG_COUNT=2147483647"}, []GitConfigEntry{{Key: "a.b", Value: "1"}}); err == nil {
		t.Error("expected overflow error for GIT_CONFIG_COUNT=INT_MAX")
	}
}
