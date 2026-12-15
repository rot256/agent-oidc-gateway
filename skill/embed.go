// Package skill holds the bx agent skills: the default SKILL.md, the
// alternative intent-first/SKILL.md, and the shared reference pages under
// references/. bx embeds exactly these files ("bx skill" and
// "bx skill --intent-first"), and the release tarball ships both variants
// (skill/ and skill-intent-first/) from this directory, so there is one copy.
// Go source here is not part of the skill.
package skill

import (
	"embed"
	"io"
	"io/fs"
)

//go:embed SKILL.md references/*.md
var files embed.FS

//go:embed intent-first/SKILL.md
var intentFirstFiles embed.FS

// FS returns the default skill's files: SKILL.md and references/*.md.
func FS() fs.FS { return files }

// IntentFirstFS returns the alternative intent-first skill's files: the
// intent-first SKILL.md together with the shared references/*.md pages.
func IntentFirstFS() fs.FS { return intentFirstFS{} }

type intentFirstFS struct{}

func (i intentFirstFS) Open(name string) (fs.File, error) {
	if name == "SKILL.md" {
		return intentFirstFiles.Open("intent-first/SKILL.md")
	}
	f, err := files.Open(name)
	if err != nil || name != "." {
		return f, err
	}
	entries, err := i.ReadDir(".")
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return &intentFirstRootDir{File: f, entries: entries}, nil
}

func (intentFirstFS) ReadFile(name string) ([]byte, error) {
	if name == "SKILL.md" {
		return intentFirstFiles.ReadFile("intent-first/SKILL.md")
	}
	return files.ReadFile(name)
}

func (intentFirstFS) ReadDir(name string) ([]fs.DirEntry, error) {
	entries, err := files.ReadDir(name)
	if err != nil || name != "." {
		return entries, err
	}
	altEntries, err := intentFirstFiles.ReadDir("intent-first")
	if err != nil || len(altEntries) != 1 {
		return entries, err
	}
	out := make([]fs.DirEntry, len(entries))
	copy(out, entries)
	for i, e := range out {
		if e.Name() == "SKILL.md" {
			out[i] = altEntries[0]
			break
		}
	}
	return out, nil
}

type intentFirstRootDir struct {
	fs.File
	entries []fs.DirEntry
	offset  int
}

func (d *intentFirstRootDir) ReadDir(n int) ([]fs.DirEntry, error) {
	if n <= 0 {
		out := d.entries[d.offset:]
		d.offset = len(d.entries)
		return out, nil
	}
	if d.offset >= len(d.entries) {
		return nil, io.EOF
	}
	end := min(d.offset+n, len(d.entries))
	out := d.entries[d.offset:end]
	d.offset = end
	return out, nil
}
