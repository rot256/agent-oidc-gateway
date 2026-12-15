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

	"github.com/rot256/agent-oidc-gateway/internal/gitgw"
	"github.com/rot256/agent-oidc-gateway/internal/termtext"
	"github.com/rot256/agent-oidc-gateway/internal/tlsutil"
)

func isDisplaySafeRune(r rune) bool {
	return unicode.IsPrint(r) &&
		!unicode.Is(unicode.Cf, r) &&
		!unicode.Is(unicode.Variation_Selector, r) &&
		!unicode.Is(unicode.Other_Default_Ignorable_Code_Point, r)
}

func writeEscapedByte(b *strings.Builder, v byte) {
	const hex = "0123456789abcdef"
	b.WriteString(`\x`)
	b.WriteByte(hex[v>>4])
	b.WriteByte(hex[v&0x0f])
}

func writeEscapedRune(b *strings.Builder, r rune) {
	switch r {
	case '\\':
		b.WriteString(`\\`)
	case '\n':
		b.WriteString(`\n`)
	case '\r':
		b.WriteString(`\r`)
	case '\t':
		b.WriteString(`\t`)
	default:
		if r < 0x80 {
			writeEscapedByte(b, byte(r))
		} else if r <= 0xFFFF {
			fmt.Fprintf(b, `\u%04x`, r)
		} else {
			fmt.Fprintf(b, `\U%08x`, r)
		}
	}
}

func escapeDisplayRunes(s string, multiline bool) string {
	if s == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		r, width := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && width == 1 {
			writeEscapedByte(&b, s[i])
			i++
			continue
		}
		if r == '\\' {
			b.WriteString(`\\`)
			i += width
			continue
		}
		if multiline && (r == '\n' || r == '\t') {
			b.WriteRune(r)
			i += width
			continue
		}
		if isDisplaySafeRune(r) {
			b.WriteRune(r)
		} else {
			writeEscapedRune(&b, r)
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

// notedError is err followed by a fixed note gw adds, such as what to check
// next. It displays as err's own diagnostic followed by the note, so the
// note never hides err's hint and err is never sanitized twice.
type notedError struct {
	err  error
	note string // gw-authored, terminal-safe
}

func (e *notedError) Error() string { return e.err.Error() + e.note }
func (e *notedError) Unwrap() error { return e.err }

// withNote returns err followed by note when displayed.
func withNote(err error, note string) error { return &notedError{err: err, note: note} }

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
	var noted *notedError
	if errors.As(err, &noted) {
		return FormatClientError(noted.err) + noted.note
	}
	var missingErr *MissingGrantError
	if errors.As(err, &missingErr) {
		// Error is built from sanitized parts and a terminal-safe hint.
		return missingErr.Error()
	}
	var hintErr *hintedError
	if errors.As(err, &hintErr) {
		return SanitizeDisplayText(hintErr.Error())
	}
	var deniedErr *SSHPermissionDeniedError
	if errors.As(err, &deniedErr) {
		return SanitizeDisplayText(deniedErr.Error())
	}
	var authClosedErr *SSHAuthConnectionClosedError
	if errors.As(err, &authClosedErr) {
		return SanitizeDisplayText(authClosedErr.Error())
	}
	var commitErr *LocalCommitError
	if errors.As(err, &commitErr) {
		return SanitizeDisplayText(commitErr.Error())
	}
	var safeErr *safeClientError
	if errors.As(err, &safeErr) {
		return SanitizeDisplayText(safeErr.msg)
	}
	var replace *ReplaceRequiredError
	if errors.As(err, &replace) {
		return replace.Error() // sanitized by construction
	}
	var unreadable *UnreadableEnrollmentError
	if errors.As(err, &unreadable) {
		return "this workspace's enrollment cannot be read (written by another bx version, or damaged); inspect it, or set BX_DIR to a fresh directory and run \"bx init\""
	}
	if errors.Is(err, gitgw.ErrLFSUnsupported) {
		return "Git LFS is not supported through Bastion: git fetch and push work, LFS objects do not"
	}
	var gitTransportErr *GitTransportError
	if errors.As(err, &gitTransportErr) {
		return gitTransportErr.message()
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
		// Error is safe by construction: fixed text and sanitized parts.
		return withGrantHint(apiErr.Error(), apiErr)
	}
	var transportErr *TransportError
	if errors.As(err, &transportErr) {
		return transportErr.message
	}
	if isServerCertError(err) {
		return "Bastion server certificate verification failed"
	}
	if msg, ok := proxyConfigErrorMessage(err); ok {
		return msg
	}
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		if urlErr.Timeout() {
			return "request timed out"
		}
		return "could not reach Bastion"
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		if opErr.Timeout() {
			return "request timed out"
		}
		return "could not reach Bastion"
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		if dnsErr.Timeout() {
			return "request timed out"
		}
		return "could not reach Bastion"
	}
	var addrErr *net.AddrError
	if errors.As(err, &addrErr) {
		return "could not reach Bastion"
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
	return "Bastion operation failed"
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
	ErrWorkspaceMigrated,
	ErrAlreadyMigrated,
	ErrMigrationTargetExists,
	ErrWorkspaceBusy,
	ErrWorkspaceNotFound,
	ErrWorkspaceDisappeared,
	ErrCertificateExpired,
	ErrCertificateNotYetValid,
	ErrGatewayLocked,
	ErrGatewayShuttingDown,
	ErrOriginMismatch,
	ErrPathRejected,
	ErrRunUsage,
	ErrAWSUsage,
	ErrAWSGrant,
	ErrHCloudUsage,
	ErrHCloudGrant,
	ErrHCloudOffline,
	ErrCloudflareUsage,
	ErrCloudflareOffline,
	ErrForwardGrant,
	ErrCloudflareNotConfigured,
	ErrRawGrant,
	ErrStoredMissing,
	ErrStoredGrant,
	ErrServiceCAUsage,
	ErrGitHubRequestTooLarge,
	ErrRepoSelection,
	ErrNotOnLocalBranch,
	ErrSSHExecRejected,
	ErrPendingRequestGone,
	ErrPendingRequestLost,
	ErrSignatureFileExists,
	ErrMissingSignCommitGrant,
	ErrMissingSignTagGrant,
	ErrInvalidGatewaySigningKey,
	ErrUnexpectedSignHelperArgs,
	ErrSignProgramLookup,
	ErrInvalidGitBin,
	errResponseTooLarge,
	errRawReply,
	errStoredReply,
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
	var tagGrantErr *MissingSignTagGrantError
	if errors.As(err, &tagGrantErr) {
		return tagGrantErr.Error(), true
	}
	var identErr *CommitIdentityMismatchError
	if errors.As(err, &identErr) {
		return identErr.Error(), true
	}
	var tagIdentErr *TagIdentityMismatchError
	if errors.As(err, &tagIdentErr) {
		return tagIdentErr.Error(), true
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
	var replaceErr *ReplaceRequiredError
	if errors.As(err, &replaceErr) {
		return replaceErr.Error(), true
	}
	var rejectedErr *identityRejectedError
	if errors.As(err, &rejectedErr) {
		return rejectedErr.Error(), true
	}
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
	var migErr *workspaceMigratedError
	if errors.As(err, &migErr) {
		return migErr.Error(), true
	}
	var awsPathErr awsConfigPathError
	if errors.As(err, &awsPathErr) {
		return awsPathErr.Error(), true
	}
	var protoErr *ProtocolError
	if errors.As(err, &protoErr) {
		return protoErr.Error(), true
	}
	for _, sentinel := range safeClientSentinels {
		if errors.Is(err, sentinel) {
			return sentinel.Error(), true
		}
	}
	return "", false
}

// SanitizeDisplayText visibly escapes literal backslashes, line breaks, tabs,
// C0/C1 control characters, Unicode format/BiDi characters (unicode.Cf),
// variation selectors, and other non-printable or invisible runes so distinct
// inputs always render distinctly without raw control or format runes reaching
// terminal output.
func SanitizeDisplayText(s string) string {
	return escapeDisplayRunes(s, false)
}

// SanitizeMultilineDisplayText preserves LF and TAB for Markdown layout and
// indentation while visibly escaping literal backslashes, CR (rendering CRLF
// distinguishably from LF and escaping bare CR), C0/C1 controls, Unicode
// format/BiDi characters (unicode.Cf), variation selectors, and other
// non-printable or invisible runes.
func SanitizeMultilineDisplayText(s string) string {
	return escapeDisplayRunes(s, true)
}

// EscapeDisplayName formats an identifier (such as a branch name or grant
// target) for human-readable terminal output without dropping characters:
// control characters, Unicode format/BiDi/joiner characters (unicode.Cf, such
// as ZWJ), and non-ASCII whitespace (such as NBSP) are rendered visibly as
// \uXXXX (or \UXXXXXXXX above U+FFFF).
func EscapeDisplayName(s string) string {
	return termtext.EscapeDisplayName(s)
}
