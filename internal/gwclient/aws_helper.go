package gwclient

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unicode"

	"golang.org/x/sys/unix"
)

const (
	AWSHelperName  = "gw-aws-credentials"
	awsBindingName = "aws-binding"
	helperBinDir   = "bin"
	awsHomeDir     = "aws-home"
)

var errAWSRewire = errors.New("AWS wiring does not match this workspace; run \"gw aws\" or regenerate \"gw env aws\"")

// awsProcessLine uses the common subset of botocore's shlex and the Go SDK's
// shell. The Go INI parser would strip the outer quotes if the first word
// were quoted. In particular it cannot handle '=' in the first quoted word.
func awsProcessLine(helper string, sel AWSSelection) (string, error) {
	if !filepath.IsAbs(helper) || filepath.Clean(helper) != helper ||
		strings.ContainsAny(helper, "'\"=\x60\\#;[]") ||
		strings.ContainsFunc(helper, func(r rune) bool { return unicode.IsControl(r) || (unicode.IsSpace(r) && r != ' ') }) {
		return "", fmt.Errorf("the workspace path cannot be used for AWS credentials; choose a different GW_DIR")
	}
	line := "/usr/bin/env " + shellQuote(helper)
	if sel.Target != "" {
		line += " " + shellQuote(sel.Target)
	}
	if sel.SourceIP != "" {
		line += " " + shellQuote(sel.SourceIP)
	}
	return line, nil
}

func shellQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "'\"'\"'") + "'"
}

func awsBinding(g *LoadedGeneration) []byte {
	return []byte(g.Record.Origin + "\n" + g.Record.PrincipalID + "\n")
}

func installedExecutable() (string, error) {
	path, err := os.Executable()
	if err == nil {
		path, err = filepath.EvalSymlinks(path)
	}
	if err != nil || !filepath.IsAbs(path) {
		return "", fmt.Errorf("could not find the installed gw executable")
	}
	var st syscall.Stat_t
	if err := syscall.Stat(path, &st); err != nil || st.Mode&syscall.S_IFMT != syscall.S_IFREG ||
		st.Mode&0o111 == 0 || st.Mode&0o022 != 0 || (st.Uid != 0 && st.Uid != uint32(os.Geteuid())) {
		return "", fmt.Errorf("installed gw executable is not a trusted file")
	}
	dirFD, _, err := openDirNoFollow(filepath.Dir(path), false)
	if err != nil {
		return "", fmt.Errorf("installed gw executable is not in a trusted directory")
	}
	_ = syscall.Close(dirFD)
	return path, nil
}

func (w *Workspace) awsGenerationDir(generation, name string, create bool) (int, error) {
	gensFD, err := openPrivateSubdir(w.dirFD, gensDirName)
	if err != nil {
		return -1, err
	}
	defer syscall.Close(gensFD)
	genFD, err := openPrivateSubdir(gensFD, generation)
	if err != nil {
		return -1, err
	}
	defer syscall.Close(genFD)
	if !create {
		return openPrivateSubdir(genFD, name)
	}
	fd, err := ensurePrivateSubdir(genFD, name)
	if err != nil {
		return -1, err
	}
	if err := syscall.Fsync(genFD); err != nil {
		_ = syscall.Close(fd)
		return -1, err
	}
	return fd, nil
}

func (w *Workspace) ensureAWSHome(g *LoadedGeneration) (string, error) {
	fd, err := w.awsGenerationDir(g.ID, awsHomeDir, true)
	if err != nil {
		return "", fmt.Errorf("could not prepare isolated AWS home: %w", err)
	}
	_ = syscall.Close(fd)
	return filepath.Join(g.Dir, awsHomeDir), nil
}

func (w *Workspace) ensureAWSHelper(ctx context.Context, g *LoadedGeneration) error {
	exe, err := installedExecutable()
	if err != nil {
		return err
	}
	lock, err := w.LockExclusiveContext(ctx)
	if err != nil {
		return err
	}
	defer lock.Unlock()
	current, err := w.CurrentGenerationID()
	if err != nil {
		return err
	}
	if current != g.ID {
		return ErrGenerationRetired
	}
	fd, err := w.awsGenerationDir(g.ID, helperBinDir, true)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	want := awsBinding(g)
	switch err := verifyPrivateFileContentAt(fd, awsBindingName, want); {
	case err == nil:
	case errors.Is(err, os.ErrNotExist):
		if err := writeFileAtomicAt(fd, awsBindingName, want); err != nil {
			return err
		}
	default:
		return errAWSRewire
	}
	if err := unix.Symlinkat(exe, fd, AWSHelperName); err != nil && err != syscall.EEXIST {
		return fmt.Errorf("could not install AWS credentials helper: %w", err)
	}
	if !isAWSHelperLink(fd, exe) {
		return fmt.Errorf("AWS helper points to a different gw installation; use the original installation or re-enroll in another workspace")
	}
	return syscall.Fsync(fd)
}

func isAWSHelperLink(fd int, exe string) bool {
	var st unix.Stat_t
	if err := unix.Fstatat(fd, AWSHelperName, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil ||
		st.Mode&unix.S_IFMT != unix.S_IFLNK || st.Nlink != 1 || st.Uid != uint32(os.Geteuid()) {
		return false
	}
	buf := make([]byte, len(exe)+1)
	n, err := unix.Readlinkat(fd, AWSHelperName, buf)
	return err == nil && bytes.Equal(buf[:n], []byte(exe))
}

// ReadAWSCredentialProcess admits only a validated generation's own helper
// link. Workspace discovery never falls back to the helper's inherited cwd.
func ReadAWSCredentialProcess(ctx context.Context, launcher string, sel AWSSelection, opts SessionOptions) (AWSCredentialProcess, error) {
	bin := filepath.Dir(launcher)
	gen := filepath.Dir(bin)
	gens := filepath.Dir(gen)
	root := filepath.Dir(gens)
	genID := filepath.Base(gen)
	if !filepath.IsAbs(launcher) || filepath.Clean(launcher) != launcher ||
		filepath.Base(launcher) != AWSHelperName || filepath.Base(bin) != helperBinDir ||
		filepath.Base(gens) != gensDirName || validateGenerationID(genID) != nil {
		return AWSCredentialProcess{}, errAWSRewire
	}
	currentEnv := defaultGetenv(opts.Getenv)
	if sel.Target == "" {
		var err error
		sel, err = awsEnvSelection(currentEnv)
		if err != nil {
			return AWSCredentialProcess{}, err
		}
	}

	opts.Getenv = func(key string) string {
		if key == EnvDir {
			return root
		}
		return currentEnv(key)
	}
	opts.ExpectedGeneration = genID
	opts.Mode = CallModeWrapper
	opts.checkGeneration = func(w *Workspace, g *LoadedGeneration) error {
		exe, err := installedExecutable()
		if err != nil {
			return err
		}
		fd, err := w.awsGenerationDir(g.ID, helperBinDir, false)
		if err != nil {
			return errAWSRewire
		}
		defer syscall.Close(fd)
		if !isAWSHelperLink(fd, exe) || verifyPrivateFileContentAt(fd, awsBindingName, awsBinding(g)) != nil {
			return errAWSRewire
		}
		return nil
	}
	s, err := OpenGatewaySession(ctx, opts)
	if err != nil {
		return AWSCredentialProcess{}, err
	}
	defer s.Close()
	if sel.Target != "" && sel.SourceIP == "" {
		sel, err = s.selectAWS(ctx, sel)
		if err != nil {
			return AWSCredentialProcess{}, err
		}
	}
	return s.fetchAWSCredentials(ctx, sel)
}
