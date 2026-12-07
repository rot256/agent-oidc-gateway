package buildinfo

import "testing"

func TestSemverAndValidReleaseTag(t *testing.T) {
	cases := []struct {
		in             string
		wantSemver     string
		wantReleaseTag bool
	}{
		{"v0.1.1", "v0.1.1", true},
		{"0.1.1", "v0.1.1", false},
		{"v0.1.1-ci", "v0.1.1-ci", true},
		{"v0.1.1-1", "v0.1.1-1", true},
		{"v1.2.3-rc.1", "v1.2.3-rc.1", true},
		{"v1.2.3+build.7", "v1.2.3+build.7", true},
		{"v1.2.3-alpha.1+build.42", "v1.2.3-alpha.1+build.42", true},
		{"v0.1.1-01", "", false},
		{"v0.1.1-rc.01", "", false},
		{"v01.1.1", "", false},
		{"v0.01.1", "", false},
		{"v0.1.01", "", false},
		{"vv0.1.1", "", false},
		{"v0.1.1+bad_meta", "", false},
		{"v0.1", "", false},
		{"v1", "", false},
		{"(devel)", "", false},
		{"f13aef0", "", false},
		{"", "", false},
	}
	for _, tc := range cases {
		if got := Semver(tc.in); got != tc.wantSemver {
			t.Errorf("Semver(%q) = %q, want %q", tc.in, got, tc.wantSemver)
		}
		if got := ValidReleaseTag(tc.in); got != tc.wantReleaseTag {
			t.Errorf("ValidReleaseTag(%q) = %v, want %v", tc.in, got, tc.wantReleaseTag)
		}
	}
}
