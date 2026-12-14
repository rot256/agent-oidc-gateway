// Package releasenotes checks the release notes that drive a release. A
// release pull request into main adds release-notes/<tag>.md, where <tag> is
// the release's v-prefixed semantic version; merging it tags that commit and
// publishes the release with the file as its notes.
package releasenotes

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"slices"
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
	// ErrNotHigher marks a new release version not above the latest release tag.
	ErrNotHigher = errors.New("version is not higher than the latest release")
	// ErrMissing marks a release without its release-notes file.
	ErrMissing = errors.New("release notes file is missing")
	// ErrEmpty marks a release-notes file with no notes.
	ErrEmpty = errors.New("release notes are empty")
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

// newVersion checks that tag may be released after the existing tags.
func newVersion(tag string, tags []string) error {
	if latest := Latest(tags); latest != "" && semver.Compare(tag, latest) <= 0 {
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
	raw, err := fs.ReadFile(fsys, p)
	if errors.Is(err, fs.ErrNotExist) {
		return "", fmt.Errorf("%s: %w", p, ErrMissing)
	}
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(string(raw)) == "" {
		return "", fmt.Errorf("%s: %w", p, ErrEmpty)
	}
	return p, nil
}

// CheckAdded checks the files a pull request adds under Dir (added), given
// the repository's tags and the pull request's tree (fsys). A pull request
// adds no release-notes file, or exactly one for a new release: a valid
// version above the latest release tag, with non-empty notes. It returns the
// new release's tag, or "" when the pull request releases nothing.
func CheckAdded(fsys fs.FS, added, tags []string) (string, error) {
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
	if err := newVersion(tag, tags); err != nil {
		return "", err
	}
	if _, err := Notes(fsys, tag); err != nil {
		return "", err
	}
	return tag, nil
}

// Current returns the release that the release notes in fsys (a checkout of
// main) call for: the highest version among them, and whether it is already
// tagged. Every other release-notes file must be tagged already, and an
// untagged version must be above the latest release tag. It returns "" when
// Dir is absent or empty.
func Current(fsys fs.FS, tags []string) (tag string, tagged bool, err error) {
	entries, err := fs.ReadDir(fsys, Dir)
	if errors.Is(err, fs.ErrNotExist) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	var untagged []string
	for _, e := range entries {
		v, err := VersionOf(Dir + "/" + e.Name())
		if err != nil {
			return "", false, err
		}
		if !e.Type().IsRegular() {
			return "", false, fmt.Errorf("%s: %w", File(v), ErrName)
		}
		if tag == "" || semver.Compare(v, tag) > 0 {
			tag = v
		}
		if !slices.Contains(tags, v) {
			untagged = append(untagged, File(v))
		}
	}
	switch {
	case tag == "":
		return "", false, nil
	case len(untagged) > 1:
		return "", false, fmt.Errorf("%s have no tag: %w", strings.Join(untagged, ", "), ErrSeveral)
	case len(untagged) == 1 && untagged[0] != File(tag):
		return "", false, fmt.Errorf("%s has no tag but %s is newer: %w", untagged[0], tag, ErrNotHigher)
	case len(untagged) == 0:
		return tag, true, nil
	}
	if err := newVersion(tag, tags); err != nil {
		return "", false, err
	}
	if _, err := Notes(fsys, tag); err != nil {
		return "", false, err
	}
	return tag, false, nil
}
