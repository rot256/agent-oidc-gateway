package gwclient

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf8"
)

const (
	// AWSCredentialProcessInternalFlag is the internal flag used when gw
	// invokes itself as the AWS credential_process helper.
	AWSCredentialProcessInternalFlag = "--gw-aws-credential-process"
	awsHomeDir                       = "aws-home"
)

var (
	errAWSRewire            = errors.New("AWS wiring does not match this workspace; run \"gw aws\" or regenerate \"gw env aws\"")
	testAfterAWSSessionOpen atomic.Pointer[func()]
	testAWSHelperTimeout    atomic.Int64
)

func isAWSPathByte(c byte) bool {
	switch {
	case 'a' <= c && c <= 'z':
		return true
	case 'A' <= c && c <= 'Z':
		return true
	case '0' <= c && c <= '9':
		return true
	}
	switch c {
	case ' ', '.', '_', '-', '+', '/', '@', ',', ':':
		return true
	default:
		return false
	}
}

func formatOffendingAWSPathChar(tail string) string {
	r, size := utf8.DecodeRuneInString(tail)
	if r == utf8.RuneError && size == 1 {
		return fmt.Sprintf("'\\x%02x'", tail[0])
	}
	return strconv.QuoteRuneToASCII(r)
}

func validateAWSConfigPath(label, p, remedy string) error {
	if !filepath.IsAbs(p) || filepath.Clean(p) != p {
		return fmt.Errorf("%s %s must be a clean absolute path%s", label, strconv.QuoteToASCII(p), remedy)
	}
	for i := 0; i < len(p); i++ {
		if !isAWSPathByte(p[i]) {
			return fmt.Errorf("%s %s contains unsupported character %s for AWS config (allowed: letters, digits, space, and . _ - + / @ , :)%s",
				label, strconv.QuoteToASCII(p), formatOffendingAWSPathChar(p[i:]), remedy)
		}
	}
	return nil
}

// awsProcessLine formats a credential_process command invoking the installed gw
// executable directly by absolute path. Both paths are restricted to a
// conservative ASCII alphabet (letters, digits, space, and . _ - + / @ , :)
// and single-quoted with shellQuote. Placing the unquoted 32-hex generation ID
// last ensures the INI value starts with "'" and ends with a hex digit so
// aws-sdk-go-v2's INI parser never strips outer matching quotes.
func awsProcessLine(executable, workspaceDir, genID string, sel AWSSelection) (string, error) {
	if err := validateAWSConfigPath("installed gw path", executable, ""); err != nil {
		return "", err
	}
	if err := validateAWSConfigPath("workspace path", workspaceDir, "; choose a different "+EnvDir); err != nil {
		return "", err
	}
	if err := validateGenerationID(genID); err != nil {
		return "", err
	}
	if sel.Target == "" && sel.SourceIP != "" {
		return "", fmt.Errorf("%w: %s requires %s", ErrAWSUsage, EnvAWSSourceIP, EnvAWSTarget)
	}
	if sel.Target != "" {
		var err error
		sel, err = ParseAWSSelection(sel.Target, sel.SourceIP)
		if err != nil {
			return "", err
		}
	}
	line := shellQuote(executable) + " " + AWSCredentialProcessInternalFlag + " " + shellQuote(workspaceDir)
	if sel.Target != "" {
		line += " " + shellQuote(sel.Target)
	}
	if sel.SourceIP != "" {
		line += " " + shellQuote(sel.SourceIP)
	}
	line += " " + genID
	return line, nil
}

func shellQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "'\"'\"'") + "'"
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

func (w *Workspace) ensureAWSHome(ctx context.Context, g *LoadedGeneration) (string, error) {
	lock, err := w.LockExclusiveContext(ctx)
	if err != nil {
		return "", err
	}
	defer lock.Unlock()
	current, err := w.CurrentGenerationID()
	if err != nil {
		return "", err
	}
	if current != g.ID {
		return "", ErrGenerationRetired
	}
	gensFD, err := openPrivateSubdir(w.dirFD, gensDirName)
	if err != nil {
		return "", fmt.Errorf("could not prepare isolated AWS home: %w", err)
	}
	defer syscall.Close(gensFD)
	genFD, err := openPrivateSubdir(gensFD, g.ID)
	if err != nil {
		return "", fmt.Errorf("could not prepare isolated AWS home: %w", err)
	}
	defer syscall.Close(genFD)
	fd, err := ensurePrivateSubdir(genFD, awsHomeDir)
	if err != nil {
		return "", fmt.Errorf("could not prepare isolated AWS home: %w", err)
	}
	_ = syscall.Close(fd)
	if err := syscall.Fsync(genFD); err != nil {
		return "", fmt.Errorf("could not prepare isolated AWS home: %w", err)
	}
	return filepath.Join(g.Dir, awsHomeDir), nil
}

// ReadAWSCredentialProcess vends AWS credentials bound strictly to the explicit
// workspace directory and generation ID. Workspace discovery never inspects or
// falls back to the helper's inherited cwd or ambient GW_DIR. One overall
// deadline created at entry bounds every workspace lock wait (discovery,
// generation load, renewal, and vend recheck) as well as the gateway fetch,
// while holding the workspace shared lock across generation revalidation and
// vending so concurrent re-enrollment or pruning cannot retire it mid-vend.
func ReadAWSCredentialProcess(ctx context.Context, workspaceDir, genID string, sel AWSSelection, opts SessionOptions) (AWSCredentialProcess, error) {
	if validateAWSConfigPath("workspace path", workspaceDir, "") != nil || validateGenerationID(genID) != nil {
		return AWSCredentialProcess{}, errAWSRewire
	}
	if sel.Target == "" && sel.SourceIP != "" {
		return AWSCredentialProcess{}, fmt.Errorf("%w: %s requires %s", ErrAWSUsage, EnvAWSSourceIP, EnvAWSTarget)
	}
	if sel.Target != "" {
		var err error
		sel, err = ParseAWSSelection(sel.Target, sel.SourceIP)
		if err != nil {
			return AWSCredentialProcess{}, err
		}
	}
	currentEnv := defaultGetenv(opts.Getenv)
	if sel.Target == "" {
		var err error
		sel, err = awsEnvSelection(currentEnv)
		if err != nil {
			return AWSCredentialProcess{}, err
		}
	}

	timeout := defaultControlTimeout
	if override := testAWSHelperTimeout.Load(); override > 0 {
		timeout = time.Duration(override)
	}
	helperCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	wrapHelperErr := func(err error, stage string) error {
		if err == nil {
			return nil
		}
		if cerr := ctx.Err(); errors.Is(cerr, context.Canceled) {
			return cerr
		}
		if errors.Is(err, context.DeadlineExceeded) {
			switch stage {
			case "fetch":
				return fmt.Errorf("timed out fetching AWS credentials (%w); check gateway connectivity and retry", context.DeadlineExceeded)
			case "renew":
				return fmt.Errorf("timed out renewing client certificate (%w); check gateway connectivity and retry", context.DeadlineExceeded)
			default:
				return fmt.Errorf("timed out waiting for workspace lock (%w); wait for any concurrent gw command to finish and retry", context.DeadlineExceeded)
			}
		}
		return err
	}

	opts.Cwd = ""
	opts.Getenv = func(key string) string {
		if key == EnvDir {
			return workspaceDir
		}
		return currentEnv(key)
	}
	opts.ExpectedGeneration = genID
	opts.Mode = CallModeWrapper
	s, err := OpenGatewaySession(helperCtx, opts)
	if err != nil {
		return AWSCredentialProcess{}, wrapHelperErr(err, "lock")
	}
	defer s.Close()
	if s.renewPosted && helperCtx.Err() != nil {
		return AWSCredentialProcess{}, wrapHelperErr(helperCtx.Err(), "renew")
	}

	if hook := testAfterAWSSessionOpen.Load(); hook != nil {
		(*hook)()
	}

	lock, err := s.Workspace.LockSharedContext(helperCtx)
	if err != nil {
		return AWSCredentialProcess{}, wrapHelperErr(err, "lock")
	}
	defer lock.Unlock()

	curID, err := s.Workspace.CurrentGenerationID()
	if err != nil {
		return AWSCredentialProcess{}, err
	}
	if curID != genID {
		return AWSCredentialProcess{}, fmt.Errorf("%w: %s", ErrGenerationRetired, genID)
	}

	if sel.Target != "" && sel.SourceIP == "" {
		sel, err = s.selectAWSReadOnly(helperCtx, sel)
		if err != nil {
			return AWSCredentialProcess{}, wrapHelperErr(err, "fetch")
		}
	}
	creds, err := s.fetchAWSCredentials(helperCtx, sel)
	if err != nil {
		return AWSCredentialProcess{}, wrapHelperErr(err, "fetch")
	}
	return creds, nil
}
