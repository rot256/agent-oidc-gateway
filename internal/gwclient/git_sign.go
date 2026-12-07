package gwclient

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/rot256/agent-oidc-gateway/internal/gitident"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
)

const (
	// envGitSignGen carries the active workspace generation ID from `gw git`
	// into `gw -Y sign ...` so a retired generation is never silently adopted.
	envGitSignGen = "GW_INTERNAL_SIGN_GENERATION"

	maxSignKeyFileBytes  = 64 << 10
	maxSignStderrBytes   = 16 << 10
	signPreflightTimeout = 10 * time.Second
)

// SignHelperAction describes the outcome of ClassifySignHelperArgs / RunSignHelper.
type SignHelperAction int

const (
	// SignHelperActionDone means the signing helper finished locally or via sign@.
	SignHelperActionDone SignHelperAction = iota
	// SignHelperActionNative means the caller should exec native ssh-keygen
	// unchanged with the original arguments and stdio before any gateway discovery.
	SignHelperActionNative
	// SignHelperActionSign indicates an exact Git signing invocation routed to sign@.
	SignHelperActionSign
)

// SignHelperInvocation is the parsed classification of `gw -Y ...` signing arguments.
type SignHelperInvocation struct {
	Action   SignHelperAction
	KeyFile  string
	DataFile string
	UseAgent bool
}

// SignHelperOptions configures RunSignHelper.
type SignHelperOptions struct {
	Cwd     string
	Getenv  GetenvFunc
	Environ []string
	Now     func() time.Time
	Stderr  io.Writer
}

// SignHelperResult is returned by RunSignHelper.
type SignHelperResult struct {
	Action    SignHelperAction
	ExitCode  int
	NativeEnv []string
}

// PrependGitConfigEnv prepends entries at indices 0..len(entries)-1 of
// GIT_CONFIG_COUNT/KEY/VALUE in environ, shifting only caller entries that
// actually exist in environ so work and memory stay O(len(environ)+len(entries))
// even when GIT_CONFIG_COUNT is malformed or huge, while preserving holes for
// Git to diagnose and keeping caller GIT_CONFIG_COUNT and -c precedence.
func PrependGitConfigEnv(environ []string, entries []GitConfigEntry) ([]string, error) {
	if len(entries) == 0 {
		out := make([]string, len(environ))
		copy(out, environ)
		return out, nil
	}

	existing := 0
	if raw, ok := lookupEnvSlice(environ, "GIT_CONFIG_COUNT"); ok {
		n, err := parseGitConfigCount(raw)
		if err != nil {
			return nil, err
		}
		existing = n
	}
	if existing > math.MaxInt32-len(entries) {
		return nil, fmt.Errorf("GIT_CONFIG_COUNT %d overflows INT_MAX when prepending %d entries", existing, len(entries))
	}

	offset := len(entries)
	total := existing + offset
	out := make([]string, 0, len(environ)+2*offset+1)
	for _, kv := range environ {
		k, v, hasEq := strings.Cut(kv, "=")
		if !hasEq {
			out = append(out, kv)
			continue
		}
		if k == "GIT_CONFIG_COUNT" {
			continue
		}
		if prefix, idx, ok := parseGitConfigIndexedVar(k); ok {
			if idx < existing {
				out = append(out, prefix+strconv.Itoa(idx+offset)+"="+v)
				continue
			}
			if idx < total {
				// Drop unreferenced entries beyond caller's GIT_CONFIG_COUNT that
				// would collide with shifted or prepended indices.
				continue
			}
		}
		out = append(out, kv)
	}

	for i, e := range entries {
		idx := strconv.Itoa(i)
		out = append(out, "GIT_CONFIG_KEY_"+idx+"="+e.Key)
		out = append(out, "GIT_CONFIG_VALUE_"+idx+"="+e.Value)
	}
	out = append(out, "GIT_CONFIG_COUNT="+strconv.Itoa(total))
	return out, nil
}

func parseGitConfigIndexedVar(key string) (prefix string, idx int, ok bool) {
	var raw string
	switch {
	case strings.HasPrefix(key, "GIT_CONFIG_KEY_"):
		prefix = "GIT_CONFIG_KEY_"
		raw = key[len(prefix):]
	case strings.HasPrefix(key, "GIT_CONFIG_VALUE_"):
		prefix = "GIT_CONFIG_VALUE_"
		raw = key[len(prefix):]
	default:
		return "", 0, false
	}
	if raw == "" || (len(raw) > 1 && raw[0] == '0') {
		return "", 0, false
	}
	var n uint64
	for i := range len(raw) {
		c := raw[i]
		if c < '0' || c > '9' {
			return "", 0, false
		}
		n = n*10 + uint64(c-'0')
		if n > math.MaxInt32 {
			return "", 0, false
		}
	}
	return prefix, int(n), true
}

// inspectSignCommitGrant validates caps.LiveGrants as proof of whether
// sign:commit is held. It rejects a missing/null live_grants field, any
// malformed entry (such as null, {}, or an empty/whitespace permission), and
// any sign:commit entry carrying a target (contradicting the targetless
// sign:commit protocol rule) so malformed or indeterminate capabilities
// responses never fall back to plain git. Well-formed unfamiliar permissions
// are accepted for forward compatibility.
func inspectSignCommitGrant(liveGrants []RequestPairResult) (bool, error) {
	if liveGrants == nil {
		return false, errors.New("gateway capabilities response omitted live_grants; check gateway version or contact the gateway operator")
	}
	hasSign := false
	for _, g := range liveGrants {
		if g.Permission == "" || strings.TrimSpace(g.Permission) != g.Permission {
			return false, errors.New("gateway capabilities response contained a malformed live_grants entry; check gateway version or contact the gateway operator")
		}
		if g.Permission == sshpolicy.PermSignCommit {
			if g.Target != "" {
				return false, errors.New("gateway capabilities response contained a malformed sign:commit live_grants entry with a target; check gateway version or contact the gateway operator")
			}
			hasSign = true
		}
	}
	return hasSign, nil
}

// lookupExplicitGWDir reports whether GW_DIR is present in the caller's
// environment (even when set to an empty string) and returns its value.
func lookupExplicitGWDir(opts GitExecOptions, getenv GetenvFunc) (val string, present bool) {
	if opts.Environ != nil {
		if v, ok := lookupEnvSlice(opts.Environ, EnvDir); ok {
			return v, true
		}
	} else if opts.Getenv == nil {
		if v, ok := os.LookupEnv(EnvDir); ok {
			return v, true
		}
	}
	if v := getenv(EnvDir); v != "" {
		return v, true
	}
	return "", false
}

// resolveTransientSigningConfig checks whether the active workspace holds a
// live sign:commit grant and, if so, returns the transient Git signing config
// entries (with gpg.ssh.program set to the absolute path of gw) and active
// generation ID.
//
// `gw git` runs as plain git (nothing signing-related added) ONLY when:
//
//	(a) GW_DIR is unset (not present in the environment) and upward discovery
//	    finds no .gw anywhere up to the ceiling/root; or
//	(c) an authenticated capabilities response with a well-formed live_grants
//	    array confirms sign:commit is not held.
//
// Every other state (empty/missing/invalid explicit GW_DIR, a discovered .gw
// that disappears or cannot be opened/validated, an existing .gw with no
// active enrollment or damaged state, expired or unrenewable leaf, missing or
// invalid GW_ORIGIN or GW_SERVER_CERT, or any capabilities failure) stops
// before git starts.
func resolveTransientSigningConfig(
	ctx context.Context,
	opts GitExecOptions,
) ([]GitConfigEntry, string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, "", err
	}
	getenv := defaultGetenv(opts.Getenv)

	envDir, dirPresent := lookupExplicitGWDir(opts, getenv)
	if dirPresent && envDir == "" {
		return nil, "", fmt.Errorf("%s is empty; unset it or set it to the workspace path", EnvDir)
	}

	probeCtx, cancel := context.WithTimeout(ctx, signPreflightTimeout)
	defer cancel()

	ws, err := DiscoverExisting(probeCtx, opts.Cwd, getenv)
	if err != nil {
		if errors.Is(err, ErrWorkspaceNotFound) {
			if dirPresent {
				return nil, "", fmt.Errorf("%s path %q does not exist; unset %s or run \"gw init\" to enroll", EnvDir, envDir, EnvDir)
			}
			// (a) GW_DIR is unset and upward discovery found no .gw -> plain git.
			// A concurrent `gw init` creating a brand-new identity cannot drop a
			// held sign:commit grant here because a freshly enrolled identity
			// starts with zero grants until a separate request is approved after
			// enrollment completes.
			return nil, "", nil
		}
		if errors.Is(err, context.DeadlineExceeded) {
			return nil, "", fmt.Errorf("timed out opening workspace (%w); wait for any concurrent gw command to finish and retry", err)
		}
		if errors.Is(err, context.Canceled) {
			return nil, "", err
		}
		if !strings.Contains(err.Error(), "; ") {
			if dirPresent {
				return nil, "", fmt.Errorf("%w; fix or unset %s", err, EnvDir)
			}
			return nil, "", fmt.Errorf("%w; fix workspace permissions or run \"gw init\" in a clean directory", err)
		}
		return nil, "", err
	}

	// Verify active enrollment before checking GW_ORIGIN/GW_SERVER_CERT so an
	// existing but unenrolled or damaged .gw stops with a clear gw init remedy.
	if _, err := ws.LoadCurrentGenerationContext(probeCtx); err != nil {
		_ = ws.Close()
		if errors.Is(err, ErrNotEnrolled) {
			return nil, "", err
		}
		if errors.Is(err, context.DeadlineExceeded) {
			return nil, "", fmt.Errorf("timed out loading workspace state (%w); wait for any concurrent gw command to finish and retry", err)
		}
		if errors.Is(err, context.Canceled) {
			return nil, "", err
		}
		return nil, "", fmt.Errorf("workspace state is damaged (%w); run \"gw init\" to re-enroll", err)
	}

	if getenv(EnvOrigin) == "" {
		_ = ws.Close()
		return nil, "", fmt.Errorf("%s is not set; set %s to the gateway HTTPS origin", EnvOrigin, EnvOrigin)
	}
	if getenv(EnvServerCert) == "" {
		_ = ws.Close()
		return nil, "", fmt.Errorf("%s is not set; set %s to the pinned server certificate path", EnvServerCert, EnvServerCert)
	}

	// openGatewaySession takes ownership of ws, validates GW_ORIGIN and
	// GW_SERVER_CERT, attempts normal renewal when eligible, and rejects an
	// expired or unrenewable leaf with a clear re-enrollment error.
	sess, err := openGatewaySession(probeCtx, SessionOptions{
		Cwd:    opts.Cwd,
		Getenv: getenv,
		Now:    opts.Now,
		Mode:   CallModeWrapper,
	}, ws)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return nil, "", fmt.Errorf("timed out opening gateway session (%w); wait for any concurrent gw command to finish or check gateway connectivity", err)
		}
		if !errors.Is(err, context.Canceled) && !strings.Contains(err.Error(), "; ") {
			return nil, "", fmt.Errorf("%w; check %s, %s, or run \"gw status\"", err, EnvOrigin, EnvServerCert)
		}
		return nil, "", err
	}
	defer sess.Close()

	caps, err := sess.GetCapabilities(probeCtx)
	if err != nil {
		return nil, "", fmt.Errorf("could not fetch gateway signing capabilities: %w; check gateway connectivity or run \"gw status\"", err)
	}
	hasSignCommit, err := inspectSignCommitGrant(caps.LiveGrants)
	if err != nil {
		return nil, "", err
	}
	if !hasSignCommit {
		// (c) Authenticated capabilities confirmed sign:commit is not held -> plain git.
		return nil, "", nil
	}
	if caps.SigningPublicKey == "" {
		return nil, "", errors.New("sign:commit grant is held but gateway has no signing public key configured; ask the gateway operator to configure signing.key")
	}
	if caps.CommitIdentity == nil || gitident.Valid(caps.CommitIdentity.Name, caps.CommitIdentity.Email) != nil {
		return nil, "", errors.New("sign:commit grant is held but gateway did not advertise a valid commit identity; ask the gateway operator to configure github.identity")
	}
	pub, err := parseValidatedSigningPublicKey([]byte(caps.SigningPublicKey))
	if err != nil {
		return nil, "", errors.New("gateway advertised an unsupported signing public key; ask the gateway operator to configure a supported signing.key")
	}
	normalizedPub := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))

	exe, err := installedExecutable()
	if err != nil {
		return nil, "", fmt.Errorf("resolve gw executable for commit signing: %w; reinstall or invoke gw by an absolute path", err)
	}
	if err := validateGitShimPath(exe); err != nil {
		return nil, "", fmt.Errorf("invalid gw executable path for commit signing: %w; move gw to a clean path without control characters", err)
	}

	entries := []GitConfigEntry{
		{Key: "gpg.format", Value: "ssh"},
		{Key: "gpg.ssh.program", Value: exe},
		{Key: "user.signingKey", Value: "key::" + normalizedPub},
		{Key: "user.name", Value: caps.CommitIdentity.Name},
		{Key: "user.email", Value: caps.CommitIdentity.Email},
		{Key: "commit.gpgSign", Value: "true"},
		{Key: "tag.gpgSign", Value: "false"},
		{Key: "push.gpgSign", Value: "false"},
	}
	genID := ""
	if g := sess.generation(); g != nil {
		genID = g.ID
	}
	return entries, genID, nil
}

// ClassifySignHelperArgs routes to the gateway ONLY when args exactly match one
// of the two argv shapes Git 2.47.3 uses for `gpg.ssh.program` signing:
//
//   - `-Y sign -n git -f <key> -U <file>`
//   - `-Y sign -n git -f <key> <file>`
//
// Every other invocation (including verify, find-principals, check-novalidate,
// match-principals, and any other ssh-keygen flags) execs native `ssh-keygen`
// unchanged before any workspace or gateway discovery.
func ClassifySignHelperArgs(args []string) SignHelperInvocation {
	var keyFile, dataFile string
	var useAgent bool

	switch len(args) {
	case 7:
		if args[0] == "-Y" && args[1] == "sign" &&
			args[2] == "-n" && args[3] == "git" &&
			args[4] == "-f" {
			keyFile = args[5]
			dataFile = args[6]
		}
	case 8:
		if args[0] == "-Y" && args[1] == "sign" &&
			args[2] == "-n" && args[3] == "git" &&
			args[4] == "-f" && args[6] == "-U" {
			keyFile = args[5]
			dataFile = args[7]
			useAgent = true
		}
	}

	if keyFile != "" && dataFile != "" && !strings.HasPrefix(dataFile, "-") {
		return SignHelperInvocation{
			Action:   SignHelperActionSign,
			KeyFile:  keyFile,
			DataFile: dataFile,
			UseAgent: useAgent,
		}
	}
	return SignHelperInvocation{Action: SignHelperActionNative}
}

// RunSignHelper implements the `gw -Y ...` entry point invoked by Git via
// `gpg.ssh.program`.
func RunSignHelper(ctx context.Context, args []string, opts SignHelperOptions) (SignHelperResult, error) {
	inv := ClassifySignHelperArgs(args)
	if inv.Action == SignHelperActionNative {
		return SignHelperResult{
			Action:    SignHelperActionNative,
			NativeEnv: StripBootstrapEnv(opts.Environ),
		}, nil
	}

	sigPath := inv.DataFile + ".sig"
	if _, err := os.Lstat(sigPath); err == nil {
		return SignHelperResult{Action: SignHelperActionDone, ExitCode: 1},
			errors.New("signature file already exists (refusing to overwrite)")
	} else if !errors.Is(err, os.ErrNotExist) {
		return SignHelperResult{Action: SignHelperActionDone, ExitCode: 1},
			fmt.Errorf("inspect signature path: %w", err)
	}

	keyBytes, err := readRegularBoundedFile(inv.KeyFile, maxSignKeyFileBytes)
	if err != nil {
		return SignHelperResult{Action: SignHelperActionDone, ExitCode: 1},
			fmt.Errorf("read signing key file: %w", err)
	}
	requestedPub, err := parseValidatedSigningPublicKey(keyBytes)
	if err != nil {
		return SignHelperResult{Action: SignHelperActionDone, ExitCode: 1},
			fmt.Errorf("invalid signing public key: %w", err)
	}

	payload, err := readRegularBoundedFile(inv.DataFile, sshpolicy.MaxSignPayloadBytes)
	if err != nil {
		if errors.Is(err, sshpolicy.ErrPayloadTooLarge) {
			return SignHelperResult{Action: SignHelperActionDone, ExitCode: 1}, err
		}
		return SignHelperResult{Action: SignHelperActionDone, ExitCode: 1},
			fmt.Errorf("read commit payload file: %w", err)
	}

	// Validate unsigned Git commit structure locally BEFORE opening the
	// workspace session or fetching capabilities over HTTPS.
	authorName, authorEmail, committerName, committerEmail, err := sshpolicy.ValidateCommitStructure(payload)
	if err != nil {
		if errors.Is(err, sshpolicy.ErrInvalidCommit) {
			return SignHelperResult{Action: SignHelperActionDone, ExitCode: 1},
				errors.New("commit signing refused: payload is not an unsigned git commit (tags, signed pushes, mergetags, and preexisting signatures are not supported)")
		}
		return SignHelperResult{Action: SignHelperActionDone, ExitCode: 1}, err
	}

	sessOpts := resolveSignSessionOptions(opts)
	sess, err := OpenGatewaySession(ctx, sessOpts)
	if err != nil {
		return SignHelperResult{Action: SignHelperActionDone, ExitCode: 1}, err
	}
	defer sess.Close()

	caps, err := sess.GetCapabilities(ctx)
	if err != nil {
		return SignHelperResult{Action: SignHelperActionDone, ExitCode: 1},
			fmt.Errorf("could not fetch gateway signing capabilities: %w; check gateway connectivity or run \"gw status\"", err)
	}
	if caps.SigningPublicKey == "" {
		return SignHelperResult{Action: SignHelperActionDone, ExitCode: 1},
			errors.New("commit signing is not configured on this gateway; ask the gateway operator to configure signing.key")
	}
	if caps.CommitIdentity == nil || gitident.Valid(caps.CommitIdentity.Name, caps.CommitIdentity.Email) != nil {
		return SignHelperResult{Action: SignHelperActionDone, ExitCode: 1},
			errors.New("gateway did not advertise a valid commit identity; ask the gateway operator to configure github.identity")
	}
	gatewayPub, err := parseValidatedSigningPublicKey([]byte(caps.SigningPublicKey))
	if err != nil {
		return SignHelperResult{Action: SignHelperActionDone, ExitCode: 1},
			errors.New("gateway advertised an unsupported signing public key; ask the gateway operator to configure a supported signing.key")
	}
	if requestedPub.Type() != gatewayPub.Type() || !bytes.Equal(requestedPub.Marshal(), gatewayPub.Marshal()) {
		return SignHelperResult{Action: SignHelperActionDone, ExitCode: 1},
			errors.New("requested signing key does not match gateway signing key; retry under gw git or ask the gateway operator about signing key rotation")
	}

	wantName := caps.CommitIdentity.Name
	wantEmail := caps.CommitIdentity.Email
	if authorName != wantName || authorEmail != wantEmail || committerName != wantName || committerEmail != wantEmail {
		return SignHelperResult{Action: SignHelperActionDone, ExitCode: 1},
			fmt.Errorf("commit author/committer does not match gateway commit identity (%s <%s>); check GIT_AUTHOR_*/GIT_COMMITTER_* or pass --no-gpg-sign",
				SanitizeDisplayText(wantName),
				SanitizeDisplayText(wantEmail))
	}

	ep, err := ResolveSSHEndpoint(caps, "", 0, sessOpts.Getenv)
	if err != nil {
		return SignHelperResult{Action: SignHelperActionDone, ExitCode: 1}, err
	}

	client, err := DialGatewaySSH(ctx, sess, "sign", ep, "tcp", 0)
	if err != nil {
		return SignHelperResult{Action: SignHelperActionDone, ExitCode: 1}, err
	}
	stopClient := context.AfterFunc(ctx, func() { _ = client.Close() })
	defer func() {
		stopClient()
		_ = client.Close()
	}()

	sigOut := &boundedBuffer{limit: sshpolicy.MaxSSHSIGArmorBytes}
	errOut := &boundedBuffer{limit: maxSignStderrBytes}
	code, err := RunSSHExec(ctx, client, SSHExecRequest{
		Command: "sign",
		Stdin:   bytes.NewReader(payload),
		Stdout:  sigOut,
		Stderr:  errOut,
	})
	if err != nil {
		return SignHelperResult{Action: SignHelperActionDone, ExitCode: 1}, err
	}
	if code != 0 {
		if msg := strings.TrimSpace(errOut.String()); msg != "" && opts.Stderr != nil {
			for line := range strings.SplitSeq(msg, "\n") {
				fmt.Fprintln(opts.Stderr, SanitizeDisplayText(line))
			}
			return SignHelperResult{Action: SignHelperActionDone, ExitCode: code}, nil
		}
		return SignHelperResult{Action: SignHelperActionDone, ExitCode: code},
			errors.New("gateway refused commit signing")
	}
	if sigOut.overflow {
		return SignHelperResult{Action: SignHelperActionDone, ExitCode: 1},
			errors.New("gateway returned an oversized SSH signature")
	}

	armoredSig := sigOut.String()
	if err := sshpolicy.VerifySSHSIG(gatewayPub, "git", payload, armoredSig); err != nil {
		return SignHelperResult{Action: SignHelperActionDone, ExitCode: 1},
			fmt.Errorf("gateway returned an invalid SSH signature: %w", err)
	}

	if err := writeSignatureFileAtomicNoClobber(sigPath, []byte(armoredSig)); err != nil {
		return SignHelperResult{Action: SignHelperActionDone, ExitCode: 1}, err
	}
	return SignHelperResult{Action: SignHelperActionDone, ExitCode: 0}, nil
}

func resolveSignSessionOptions(opts SignHelperOptions) SessionOptions {
	getenv := defaultGetenv(opts.Getenv)
	sessCwd := opts.Cwd

	if getenv(EnvDir) == "" {
		if origCwd := getenv(envGitCwd); origCwd != "" {
			sessCwd = origCwd
		}
	}

	return SessionOptions{
		Cwd:                sessCwd,
		Getenv:             getenv,
		Now:                opts.Now,
		Mode:               CallModeWrapper,
		ExpectedGeneration: getenv(envGitSignGen),
	}
}

func parseValidatedSigningPublicKey(raw []byte) (ssh.PublicKey, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, errors.New("empty signing public key")
	}
	pub, _, _, rest, err := ssh.ParseAuthorizedKey(trimmed)
	if err != nil {
		return nil, errors.New("malformed SSH public key")
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("signing key file must contain a single SSH public key")
	}
	if err := sshpolicy.ValidateSigningPublicKey(pub); err != nil {
		return nil, err
	}
	return pub, nil
}

func readRegularBoundedFile(path string, maxBytes int64) ([]byte, error) {
	if path == "" || strings.ContainsRune(path, 0) {
		return nil, errors.New("invalid file path")
	}
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()

	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return nil, err
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG {
		return nil, errors.New("not a regular file")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		if maxBytes == sshpolicy.MaxSignPayloadBytes {
			return nil, sshpolicy.ErrPayloadTooLarge
		}
		return nil, fmt.Errorf("file exceeds maximum size (%d bytes)", maxBytes)
	}
	return data, nil
}

func writeSignatureFileAtomicNoClobber(sigPath string, data []byte) error {
	dir := filepath.Dir(sigPath)
	base := filepath.Base(sigPath)
	if err := validateSingleName(base); err != nil {
		return err
	}
	dirFD, err := syscall.Open(dir, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open signature directory: %w", err)
	}
	defer syscall.Close(dirFD)

	tmpName, err := writeExclusiveTempAt(dirFD, ".tmp.gw-sig.", data)
	if err != nil {
		return fmt.Errorf("stage signature file: %w", err)
	}
	if err := renameNoReplaceAt(dirFD, tmpName, dirFD, base); err != nil {
		_ = syscall.Unlinkat(dirFD, tmpName)
		if errors.Is(err, syscall.EEXIST) {
			return errors.New("signature file already exists (refusing to overwrite)")
		}
		return fmt.Errorf("publish signature file: %w", err)
	}
	if err := syscall.Fsync(dirFD); err != nil {
		return fmt.Errorf("fsync signature directory: %w", err)
	}
	return nil
}

type boundedBuffer struct {
	buf      bytes.Buffer
	limit    int
	overflow bool
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	rem := b.limit - b.buf.Len()
	if rem <= 0 {
		b.overflow = true
		return len(p), nil
	}
	if len(p) > rem {
		_, _ = b.buf.Write(p[:rem])
		b.overflow = true
		return len(p), nil
	}
	_, _ = b.buf.Write(p)
	return len(p), nil
}

func (b *boundedBuffer) String() string {
	return b.buf.String()
}
