package buildinfo

import (
	"runtime/debug"
	"strings"

	"golang.org/x/mod/semver"
)

// releaseVersion is set by the release build with -ldflags -X.
var releaseVersion string

// Version identifies the build in the CLI.
var Version = detectVersion()

func detectVersion() string {
	if releaseVersion != "" {
		return releaseVersion
	}
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, setting := range info.Settings {
			if setting.Key == "vcs.revision" && setting.Value != "" {
				return setting.Value
			}
		}
		if info.Main.Version != "" {
			return info.Main.Version
		}
	}
	return "(devel)"
}

// Semver returns a comparable version for a full semantic version, with or
// without the Go release tag's leading v. It returns empty for other builds.
func Semver(version string) string {
	version = "v" + strings.TrimPrefix(version, "v")
	core, _, _ := strings.Cut(version, "+")
	core, _, _ = strings.Cut(core, "-")
	if strings.Count(core, ".") != 2 || !semver.IsValid(version) {
		return ""
	}
	return version
}

// ValidReleaseTag reports whether tag is a v-prefixed full semantic version
// accepted verbatim by Semver, ensuring release builds participate in the
// gateway's minimum-version compatibility check.
func ValidReleaseTag(tag string) bool {
	return strings.HasPrefix(tag, "v") && Semver(tag) == tag
}
