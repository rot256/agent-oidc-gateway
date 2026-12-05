package buildinfo

import "runtime/debug"

// releaseVersion is set by the release build with -ldflags -X.
var releaseVersion string

// Version identifies the build in the CLI and the MCP handshake.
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
