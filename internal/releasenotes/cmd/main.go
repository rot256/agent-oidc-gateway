// Command releasenotes checks release notes in a checkout of this
// repository (the current directory), with the repository's tags read from
// git.
//
//	releasenotes check <base>  a pull request (base...HEAD) adds no release
//	                           notes, or one valid new release; prints it
//	releasenotes current       prints "<tag> tagged" or "<tag> untagged" for
//	                           the release main's notes call for, or nothing
//	releasenotes notes <tag>   prints the path of tag's non-empty notes
package main

import (
	"bytes"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"strings"

	"github.com/rot256/agent-oidc-gateway/internal/releasenotes"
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
	case len(args) == 1 && args[0] == "current":
		out, err = current(fsys)
	case len(args) == 2 && args[0] == "notes":
		out, err = releasenotes.Notes(fsys, args[1])
	default:
		fmt.Fprintln(stderr, "usage: releasenotes check <base> | current | notes <tag>")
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
	added, err := gitLines("diff", "--no-renames", "--diff-filter=A", "--name-only", base+"...HEAD", "--", releasenotes.Dir+"/")
	if err != nil {
		return "", err
	}
	tags, err := gitLines("tag", "--list", "v*")
	if err != nil {
		return "", err
	}
	tag, err := releasenotes.CheckAdded(fsys, added, tags)
	if err != nil || tag == "" {
		return "", err
	}
	return "release " + tag, nil
}

func current(fsys fs.FS) (string, error) {
	tags, err := gitLines("tag", "--list", "v*")
	if err != nil {
		return "", err
	}
	tag, tagged, err := releasenotes.Current(fsys, tags)
	if err != nil || tag == "" {
		return "", err
	}
	if tagged {
		return tag + " tagged", nil
	}
	return tag + " untagged", nil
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
