package gwclient

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"unicode"
	"unicode/utf8"

	"github.com/rot256/agent-oidc-gateway/internal/termtext"
	"github.com/rot256/agent-oidc-gateway/internal/tlsutil"
)

func filterDisplayRunes(s string, multiline bool) string {
	if s == "" {
		return ""
	}
	norm := strings.ReplaceAll(s, "\r\n", "\n")
	var b strings.Builder
	b.Grow(len(norm))
	for i := 0; i < len(norm); {
		r, width := utf8.DecodeRuneInString(norm[i:])
		if nextPos, ok := termtext.SkipTerminalEscape(norm, i, r, width); ok {
			i = nextPos
			continue
		}
		if multiline {
			if r == '\n' || r == '\t' {
				b.WriteRune(r)
			} else if r != '\r' && r != '\u2028' && r != '\u2029' && !unicode.IsControl(r) && !unicode.Is(unicode.Cf, r) {
				b.WriteRune(r)
			}
		} else {
			if r == '\t' || r == '\n' || r == '\r' || r == '\u2028' || r == '\u2029' {
				b.WriteByte(' ')
			} else if !unicode.IsControl(r) && !unicode.Is(unicode.Cf, r) {
				b.WriteRune(r)
			}
		}
		i += width
	}
	return b.String()
}

// safeClientError carries a gwclient-authored diagnostic that contains no raw
// Go transport, exec, or OS error text.
type safeClientError struct {
	msg   string
	cause error
}

func (e *safeClientError) Error() string { return e.msg }
func (e *safeClientError) Unwrap() error { return e.cause }

func safeError(msg string) error {
	return &safeClientError{msg: msg}
}

func safeWrap(msg string, cause error) error {
	return &safeClientError{msg: msg, cause: cause}
}

func safeSentinel(sentinel error, suffix string) error {
	return &safeClientError{msg: sentinel.Error() + suffix, cause: sentinel}
}

// FormatClientError renders a safe, single-line diagnostic for the agent:
// RemoteAPIError status/code plus its gateway-authored message, known
// gwclient-authored diagnostics, or a fixed category for transport/exec/OS
// errors. It never prints raw Go transport, exec, or syscall error strings.
func FormatClientError(err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, context.Canceled) {
		return "interrupted"
	}
	var hintErr *hintedError
	if errors.As(err, &hintErr) {
		return SanitizeDisplayText(hintErr.Error())
	}
	var safeErr *safeClientError
	if errors.As(err, &safeErr) {
		return SanitizeDisplayText(safeErr.msg)
	}
	if msg, ok := gitSigningMessage(err); ok {
		return SanitizeDisplayText(msg)
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "request timed out"
	}
	if errors.Is(err, ErrInvalidUTF8) {
		return ErrInvalidUTF8.Error()
	}
	if errors.Is(err, ErrInvalidJSON) {
		return ErrInvalidJSON.Error()
	}
	if errors.Is(err, ErrInvalidResponse) {
		return ErrInvalidResponse.Error()
	}
	var apiErr *RemoteAPIError
	if errors.As(err, &apiErr) {
		return SanitizeDisplayText(apiErr.Error())
	}
	var transportErr *TransportError
	if errors.As(err, &transportErr) {
		return transportErr.message
	}
	if isServerCertError(err) {
		return "gateway server certificate verification failed"
	}
	if msg, ok := proxyConfigErrorMessage(err); ok {
		return msg
	}
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		if urlErr.Timeout() {
			return "request timed out"
		}
		return "could not reach gateway"
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		if opErr.Timeout() {
			return "request timed out"
		}
		return "could not reach gateway"
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		if dnsErr.Timeout() {
			return "request timed out"
		}
		return "could not reach gateway"
	}
	var addrErr *net.AddrError
	if errors.As(err, &addrErr) {
		return "could not reach gateway"
	}
	var execErr *exec.Error
	if errors.As(err, &execErr) {
		return "could not execute program"
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return "command exited with error"
	}
	if msg, ok := safeGatewayAuthoredMessage(err); ok {
		return SanitizeDisplayText(msg)
	}
	var pathErr *os.PathError
	if errors.As(err, &pathErr) {
		return "local file operation failed"
	}
	var linkErr *os.LinkError
	if errors.As(err, &linkErr) {
		return "local file operation failed"
	}
	var errno syscall.Errno
	if errors.As(err, &errno) {
		return "local system operation failed"
	}
	return "gateway operation failed"
}

func isServerCertError(err error) bool {
	if errors.Is(err, tlsutil.ErrServerCertVerification) {
		return true
	}
	var (
		certVerifyErr *tls.CertificateVerificationError
		unknownAuth   x509.UnknownAuthorityError
		certInvalid   x509.CertificateInvalidError
		hostErr       x509.HostnameError
		sysRootsErr   x509.SystemRootsError
	)
	return errors.As(err, &certVerifyErr) ||
		errors.As(err, &unknownAuth) ||
		errors.As(err, &certInvalid) ||
		errors.As(err, &hostErr) ||
		errors.As(err, &sysRootsErr)
}

func proxyConfigErrorMessage(err error) (string, bool) {
	if errors.Is(err, tlsutil.ErrInvalidProxyURL) {
		return tlsutil.ErrInvalidProxyURL.Error(), true
	}
	if errors.Is(err, tlsutil.ErrInvalidProxyCAFile) {
		return tlsutil.ErrInvalidProxyCAFile.Error(), true
	}
	return "", false
}

var safeClientSentinels = []error{
	ErrNotEnrolled,
	ErrGenerationRetired,
	ErrWorkspaceRelocated,
	ErrWorkspaceNotFound,
	ErrWorkspaceDisappeared,
	ErrCertificateExpired,
	ErrCertificateNotYetValid,
	ErrActiveEnrollment,
	ErrGatewayLocked,
	ErrGatewayShuttingDown,
	ErrOriginMismatch,
	ErrPathRejected,
	ErrConfigCapacityExceeded,
	ErrRunUsage,
	ErrAWSUsage,
	ErrAWSGrant,
	ErrHCloudUsage,
	ErrHCloudGrant,
	ErrHCloudOffline,
	ErrForwardGrant,
	ErrRawGrant,
	ErrOwnMissing,
	ErrServiceCAUsage,
	ErrGitHubRequestTooLarge,
	ErrRepoSelection,
	ErrNotOnLocalBranch,
	ErrSSHExecRejected,
	ErrSignatureFileExists,
	ErrTagSigningUnsupported,
	ErrMissingSignCommitGrant,
	ErrInvalidGatewaySigningKey,
	ErrUnexpectedSignHelperArgs,
	ErrSignProgramLookup,
	ErrInvalidGitBin,
	errResponseTooLarge,
	errRawReply,
	errOwnReply,
	errAWSRewire,
	errForwardUsage,
}

// gitSigningMessage returns the message of a typed gw git signing error. These
// errors are authored by gwclient and carry the remediation the agent needs;
// they are checked before the generic exec and OS categories because a
// signing program lookup failure wraps the underlying exec error.
func gitSigningMessage(err error) (string, bool) {
	var lookupErr *SignProgramLookupError
	if errors.As(err, &lookupErr) {
		return lookupErr.Error(), true
	}
	var argsErr *UnexpectedSignHelperArgsError
	if errors.As(err, &argsErr) {
		return argsErr.Error(), true
	}
	var payloadErr *UnsupportedSignPayloadError
	if errors.As(err, &payloadErr) {
		return payloadErr.Error(), true
	}
	var grantErr *MissingSignCommitGrantError
	if errors.As(err, &grantErr) {
		return grantErr.Error(), true
	}
	var identErr *CommitIdentityMismatchError
	if errors.As(err, &identErr) {
		return identErr.Error(), true
	}
	var notCfgErr *SigningNotConfiguredError
	if errors.As(err, &notCfgErr) {
		return notCfgErr.Error(), true
	}
	var keyErr *InvalidGatewaySigningKeyError
	if errors.As(err, &keyErr) {
		return keyErr.Error(), true
	}
	var gitBinErr *InvalidGitBinError
	if errors.As(err, &gitBinErr) {
		return gitBinErr.Error(), true
	}
	return "", false
}

// safeGatewayAuthoredMessage returns the safe diagnostic message for known
// structured error types or sentinel errors without printing arbitrary wrapped
// error chains.
func safeGatewayAuthoredMessage(err error) (string, bool) {
	var originErr *originMismatchError
	if errors.As(err, &originErr) {
		return originErr.Error(), true
	}
	var disErr *workspaceDisappearedError
	if errors.As(err, &disErr) {
		return disErr.Error(), true
	}
	var relErr *workspaceRelocatedError
	if errors.As(err, &relErr) {
		return relErr.Error(), true
	}
	var awsPathErr awsConfigPathError
	if errors.As(err, &awsPathErr) {
		return awsPathErr.Error(), true
	}
	for _, sentinel := range safeClientSentinels {
		if errors.Is(err, sentinel) {
			return sentinel.Error(), true
		}
	}
	return "", false
}

// SanitizeDisplayText removes ANSI/C1 terminal escape sequences, normalizes
// line breaks and tabs to single spaces, and strips all C0/C1 control
// characters, line/paragraph separators, and Unicode format/BiDi characters
// (unicode.Cf).
func SanitizeDisplayText(s string) string {
	return filterDisplayRunes(s, false)
}

// SanitizeMultilineDisplayText normalizes CRLF to LF, removes ANSI/C1 terminal
// escape sequences, preserves LF and TAB for Markdown layout/indentation, and
// strips bare CR, U+2028/U+2029, C0/C1 controls, and Unicode format/BiDi
// characters (unicode.Cf).
func SanitizeMultilineDisplayText(s string) string {
	return filterDisplayRunes(s, true)
}

func isInvisibleOrControlDisplayRune(r rune) bool {
	return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || (unicode.IsSpace(r) && r != ' ')
}

// EscapeDisplayName formats an identifier (such as a branch name or grant
// target) for human-readable terminal output without dropping characters:
// control characters, Unicode format/BiDi/joiner characters (unicode.Cf, such
// as ZWJ), and non-ASCII whitespace (such as NBSP) are rendered visibly as
// \uXXXX (or \UXXXXXXXX above U+FFFF).
func EscapeDisplayName(s string) string {
	if s == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if isInvisibleOrControlDisplayRune(r) {
			if r <= 0xFFFF {
				fmt.Fprintf(&b, "\\u%04x", r)
			} else {
				fmt.Fprintf(&b, "\\U%08x", r)
			}
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}
