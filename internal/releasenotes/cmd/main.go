// Command releasenotes checks release notes in a checkout of this
// repository (the current directory), with the repository's tags read from
// git.
//
//	releasenotes check <base>     checks release notes added by a pull request
//	releasenotes push <before>    prints the tag added by a push (before..HEAD)
//	releasenotes notes <tag>      prints the path of the tag's non-empty notes
//	releasenotes prerelease <tag> prints whether the tag is a prerelease
package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"slices"
	"strings"

	"github.com/rot256/agent-oidc-gateway/internal/releasenotes"
	"golang.org/x/mod/semver"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	fsys := os.DirFS(".")
	var out string
	var err error
	switch {
	case len(args) == 2 && args[0] == "check":
		out, err = check(fsys, args[1])
	case len(args) == 2 && args[0] == "push":
		out, err = push(fsys, args[1])
	case len(args) == 2 && args[0] == "prerelease":
		var tag string
		tag, err = releasenotes.VersionOf(releasenotes.File(args[1]))
		out = fmt.Sprint(semver.Prerelease(tag) != "")
	case len(args) == 2 && args[0] == "notes":
		out, err = releasenotes.Notes(fsys, args[1])
	default:
		fmt.Fprintln(stderr, "usage: releasenotes check <base> | push <before> | notes <tag> | prerelease <tag>")
		return 2
	}
	if err != nil {
		fmt.Fprintf(stderr, "releasenotes: %v\n", err)
		return 1
	}
	if out != "" {
		fmt.Fprintln(stdout, out)
	}
	return 0
}

func check(fsys fs.FS, base string) (string, error) {
	tag, err := checkRange(fsys, base, base+"...HEAD", true)
	if err != nil || tag == "" {
		return "", err
	}
	return "release " + tag, nil
}

func push(fsys fs.FS, before string) (string, error) {
	// The before tree keeps the version floor fixed across retries, even
	// when tags from later pushes have appeared.
	return checkRange(fsys, before, before+"..HEAD", false)
}

func checkRange(fsys fs.FS, base, commitRange string, includeTaggedVersions bool) (string, error) {
	tags, err := gitLines("tag", "--list", "v*")
	if err != nil {
		return "", err
	}
	if err := checkRemovedNotes(commitRange, tags); err != nil {
		return "", err
	}
	added, err := changedNotes(commitRange, "A")
	if err != nil || len(added) == 0 {
		return "", err
	}
	versions, err := noteVersions(base)
	if err != nil {
		return "", err
	}
	if includeTaggedVersions {
		versions = append(versions, tags...)
	}
	return releasenotes.CheckAdded(fsys, added, versions)
}

var errPendingNotesRemoval = errors.New("cannot remove pending release notes")

func checkRemovedNotes(commitRange string, tags []string) error {
	// Treat renames as removals and additions. A file replaced with a
	// non-regular file can also drop the version from the next base tree.
	removed, err := changedNotes(commitRange, "DT")
	if err != nil {
		return err
	}
	for _, name := range removed {
		tag, err := releasenotes.VersionOf(name)
		if err == nil && !slices.Contains(tags, tag) {
			return fmt.Errorf("%w %s: tag %s first, or ask the owner to handle this release", errPendingNotesRemoval, name, tag)
		}
	}
	return nil
}

func noteVersions(base string) ([]string, error) {
	entries, err := gitLines("ls-tree", "--full-tree", "--format=%(objectmode) %(path)", "--end-of-options", base, "--", releasenotes.Dir+"/")
	if err != nil {
		return nil, err
	}
	var versions []string
	for _, entry := range entries {
		mode, name, _ := strings.Cut(entry, " ")
		if mode != "100644" && mode != "100755" {
			continue
		}
		if tag, err := releasenotes.VersionOf(name); err == nil {
			versions = append(versions, tag)
		}
	}
	return versions, nil
}

func changedNotes(commitRange, filter string) ([]string, error) {
	return gitLines("diff", "--no-renames", "--diff-filter="+filter, "--name-only", "--end-of-options", commitRange, "--", releasenotes.Dir+"/")
}

func gitLines(args ...string) ([]string, error) {
	cmd := exec.Command("git", args...)
	var errOut bytes.Buffer
	cmd.Stderr = &errOut
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("git %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(errOut.String()))
	}
	var lines []string
	for line := range strings.SplitSeq(strings.TrimSuffix(string(out), "\n"), "\n") {
		if line != "" {
			lines = append(lines, line)
		}
	}
	return lines, nil
}
