package gwclient

// minimalSanitizedGitEnv constructs a minimal child environment for internal
// git probes, stripping all caller environment variables (including GIT_* and
// bootstrap tokens).
func minimalSanitizedGitEnv() []string {
	return []string{
		"PATH=/usr/bin:/bin",
		"HOME=/dev/null",
		"LC_ALL=C",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_TERMINAL_PROMPT=0",
		"GIT_OPTIONAL_LOCKS=0",
		"GIT_NO_LAZY_FETCH=1",
	}
}
