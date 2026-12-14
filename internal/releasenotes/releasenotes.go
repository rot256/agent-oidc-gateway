// Package releasenotes checks the release notes that drive a release. A
// release pull request into main adds release-notes/<tag>.md, where <tag> is
// the release's v-prefixed semantic version; merging it tags that commit and
// publishes the release with the file as its notes.
package releasenotes

import (
	"errors"
	"fmt"
	"io/fs"
	"os/exec"
	"path"
	"strings"

	"github.com/rot256/agent-oidc-gateway/internal/buildinfo"
	"golang.org/x/mod/semver"
)

// Dir holds the release notes, one file per release.
const Dir = "release-notes"

var (
	// ErrName marks a file in Dir not named <tag>.md for a valid release tag.
	ErrName = errors.New("release notes must be named " + Dir + "/vX.Y.Z.md with a valid release version")
	// ErrSeveral marks more than one new release in one change.
	ErrSeveral = errors.New("more than one release")
	// ErrNotHigher marks a version at or below an existing release version.
	ErrNotHigher = errors.New("version is not higher than the latest release")
	// ErrMissing marks a release without its release-notes file.
	ErrMissing = errors.New("release notes file is missing")
	// ErrEmpty marks a release-notes file with no notes.
	ErrEmpty = errors.New("release notes are empty")
	// ErrAssetName marks a tag that would produce an unusable asset filename.
	ErrAssetName = errors.New("release asset filename exceeds 255 bytes")
)

// File returns the release-notes path for tag.
func File(tag string) string { return Dir + "/" + tag + ".md" }

// VersionOf returns the release tag a release-notes path names.
func VersionOf(p string) (string, error) {
	dir, name := path.Split(p)
	tag, ok := strings.CutSuffix(name, ".md")
	if dir != Dir+"/" || !ok || !buildinfo.ValidReleaseTag(tag) {
		return "", fmt.Errorf("%s: %w", p, ErrName)
	}
	if err := exec.Command("git", "check-ref-format", "refs/tags/"+tag).Run(); err != nil {
		return "", fmt.Errorf("%q: invalid Git tag: %w (%w)", tag, ErrName, err)
	}
	// The Sigstore bundle has the longest filename of the release assets.
	if len("agent-oidc-gateway_"+tag+".sigstore.json") > 255 {
		return "", fmt.Errorf("%q: %w", tag, ErrAssetName)
	}
	return tag, nil
}

// Latest returns the highest release tag among tags, ignoring names that are
// not release tags, or "" when there is none.
func Latest(tags []string) string {
	latest := ""
	for _, t := range tags {
		if buildinfo.ValidReleaseTag(t) && (latest == "" || semver.Compare(t, latest) > 0) {
			latest = t
		}
	}
	return latest
}

// newVersion checks that tag may be released after the known versions.
func newVersion(tag string, versions []string) error {
	if latest := Latest(versions); latest != "" && semver.Compare(tag, latest) <= 0 {
		return fmt.Errorf("%s: %w (%s)", tag, ErrNotHigher, latest)
	}
	return nil
}

// Notes checks that fsys (a checkout) holds non-empty release notes for tag
// and returns their path.
func Notes(fsys fs.FS, tag string) (string, error) {
	p := File(tag)
	if _, err := VersionOf(p); err != nil {
		return "", err
	}
	return readNotes(fsys, p)
}

func readNotes(fsys fs.FS, p string) (string, error) {
	info, err := fs.Lstat(fsys, p)
	if errors.Is(err, fs.ErrNotExist) {
		return "", fmt.Errorf("%s: %w", p, ErrMissing)
	}
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("%s: %w", p, ErrName)
	}
	raw, err := fs.ReadFile(fsys, p)
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(string(raw)) == "" {
		return "", fmt.Errorf("%s: %w", p, ErrEmpty)
	}
	return p, nil
}

// CheckAdded checks the notes a change adds under Dir against known release
// versions. It returns the new release tag, or "" when no notes were added.
func CheckAdded(fsys fs.FS, added, versions []string) (string, error) {
	switch len(added) {
	case 0:
		return "", nil
	case 1:
	default:
		return "", fmt.Errorf("%s: %w", strings.Join(added, ", "), ErrSeveral)
	}
	tag, err := VersionOf(added[0])
	if err != nil {
		return "", err
	}
	if err := newVersion(tag, versions); err != nil {
		return "", err
	}
	if _, err := readNotes(fsys, added[0]); err != nil {
		return "", err
	}
	return tag, nil
}
