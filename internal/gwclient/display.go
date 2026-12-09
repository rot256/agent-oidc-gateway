package gwclient

import (
	"context"
	"errors"
	"net"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"unicode"
	"unicode/utf8"

	"github.com/rot256/agent-oidc-gateway/internal/termtext"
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
	if errors.Is(err, context.DeadlineExceeded) {
		return "request timed out"
	}
	var apiErr *RemoteAPIError
	if errors.As(err, &apiErr) {
		return SanitizeDisplayText(apiErr.Error())
	}
	var transportErr *TransportError
	if errors.As(err, &transportErr) {
		return transportErr.message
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
	if isGatewayAuthoredError(err) {
		return SanitizeDisplayText(err.Error())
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

func isGatewayAuthoredError(err error) bool {
	if hasRemediationHint(err) {
		return true
	}
	var awsPathErr awsConfigPathError
	if errors.As(err, &awsPathErr) {
		return true
	}
	switch {
	case errors.Is(err, ErrNotEnrolled),
		errors.Is(err, ErrGenerationRetired),
		errors.Is(err, ErrWorkspaceRelocated),
		errors.Is(err, ErrWorkspaceNotFound),
		errors.Is(err, ErrWorkspaceDisappeared),
		errors.Is(err, ErrCertificateExpired),
		errors.Is(err, ErrCertificateNotYetValid),
		errors.Is(err, ErrActiveEnrollment),
		errors.Is(err, ErrGatewayLocked),
		errors.Is(err, ErrGatewayShuttingDown),
		errors.Is(err, ErrOriginMismatch),
		errors.Is(err, ErrPathRejected),
		errors.Is(err, ErrConfigCapacityExceeded),
		errors.Is(err, ErrRunUsage),
		errors.Is(err, ErrAWSUsage),
		errors.Is(err, ErrAWSGrant),
		errors.Is(err, ErrHCloudUsage),
		errors.Is(err, ErrHCloudGrant),
		errors.Is(err, ErrHCloudOffline),
		errors.Is(err, ErrForwardGrant),
		errors.Is(err, ErrRawGrant),
		errors.Is(err, ErrOwnMissing),
		errors.Is(err, ErrServiceCAUsage),
		errors.Is(err, ErrGitHubRequestTooLarge),
		errors.Is(err, ErrRepoSelection),
		errors.Is(err, ErrSSHExecRejected),
		errors.Is(err, errResponseTooLarge),
		errors.Is(err, errRawReply),
		errors.Is(err, errOwnReply),
		errors.Is(err, errAWSRewire),
		errors.Is(err, errForwardUsage):
		return true
	}
	return false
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
