// Package skill holds the gw agent skill: SKILL.md and the reference pages
// under references/. gw embeds exactly these files ("gw skill"), and the
// release tarball ships the same files from this directory, so there is
// one copy. Go source here is not part of the skill.
package skill

import (
	"embed"
	"io/fs"
)

//go:embed SKILL.md references/*.md
var files embed.FS

// FS returns the skill's files: SKILL.md and references/*.md.
func FS() fs.FS { return files }
