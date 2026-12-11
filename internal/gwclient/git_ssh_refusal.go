package gwclient

import (
	"errors"
	"regexp"
	"strings"

	"github.com/rot256/agent-oidc-gateway/internal/gitgw"
)

// ErrGitTransportRefused matches every GitTransportError with errors.Is.
var ErrGitTransportRefused = errors.New("gw git refused the SSH invocation for the gateway Git transport")

// GitTransportRefusal names why the gw git SSH shim refused to route an SSH
// invocation through the gateway.
type GitTransportRefusal int

const (
	// GitRefusedQuery: an SSH query (-G, -V, -Q, ...) names the gateway
	// alias host.
	GitRefusedQuery GitTransportRefusal = iota + 1
	// GitRefusedMalformedAlias: the destination names the gateway alias
	// host but does not parse as an SSH destination.
	GitRefusedMalformedAlias
	// GitRefusedInvalidPort: an SSH -p value is not a port number.
	GitRefusedInvalidPort
	// GitRefusedOption: an SSH -o option other than SendEnv=GIT_PROTOCOL.
	GitRefusedOption
	// GitRefusedFlag: an SSH flag other than -4, -6, -T or -p.
	GitRefusedFlag
	// GitRefusedArguments: a bad port or URI parameters in the
	// destination, or unparsable options after it.
	GitRefusedArguments
	// GitRefusedUser: an SSH user other than git.
	GitRefusedUser
	// GitRefusedPort: a port other than 22.
	GitRefusedPort
	// GitRefusedCommand: a remote command other than git-upload-pack or
	// git-receive-pack.
	GitRefusedCommand
	// GitRefusedRepository: git-upload-pack or git-receive-pack with a
	// repository argument that is not a GitHub OWNER/REPO path.
	GitRefusedRepository
)

// GitTransportError is a refusal of the gw git SSH shim. Flag is the SSH
// flag of a GitRefusedFlag refusal; Option is the key of a GitRefusedOption
// refusal when it is a plain OpenSSH option name, else empty.
type GitTransportError struct {
	Refusal GitTransportRefusal
	Flag    byte
	Option  string
	cause   error
}

func (e *GitTransportError) Error() string { return e.message() }

// Is matches ErrGitTransportRefused.
func (e *GitTransportError) Is(target error) bool { return target == ErrGitTransportRefused }

// Unwrap returns the gitgw parse error of a command or repository refusal.
func (e *GitTransportError) Unwrap() error { return e.cause }

const gitTransportAccepts = "it accepts only the SSH options git itself passes (-4, -6, -T, -p 22, -o SendEnv=GIT_PROTOCOL)"

// message is fixed text plus, for option and flag refusals, the option name
// or flag letter, both checked to be plain ASCII letters and digits.
func (e *GitTransportError) message() string {
	switch e.Refusal {
	case GitRefusedQuery:
		return "SSH queries such as ssh -G are not supported for GitHub remotes under gw git; run git fetch, pull or push instead"
	case GitRefusedMalformedAlias:
		return "the gateway remote address is malformed; use a GitHub remote such as https://github.com/OWNER/REPO.git"
	case GitRefusedInvalidPort:
		return "the SSH port is not a number; GitHub remotes under gw git use port 22"
	case GitRefusedOption:
		if e.Option != "" {
			return "SSH option -o " + e.Option + " is not supported for GitHub remotes under gw git: " + gitTransportAccepts
		}
		return "an SSH -o option is not supported for GitHub remotes under gw git: " + gitTransportAccepts
	case GitRefusedFlag:
		if isPlainASCIIAlnum(e.Flag) {
			return "SSH flag -" + string(e.Flag) + " is not supported for GitHub remotes under gw git: " + gitTransportAccepts
		}
		return "an SSH flag is not supported for GitHub remotes under gw git: " + gitTransportAccepts
	case GitRefusedArguments:
		return "invalid SSH arguments for a GitHub remote under gw git; use a remote such as git@github.com:OWNER/REPO.git"
	case GitRefusedUser:
		return "GitHub remotes under gw git use the SSH user git; use a remote such as git@github.com:OWNER/REPO.git"
	case GitRefusedPort:
		return "GitHub remotes under gw git use port 22; remove the port from the remote URL"
	case GitRefusedCommand:
		return "only git fetch and push (git-upload-pack, git-receive-pack) go through the gateway; other SSH commands are not supported"
	case GitRefusedRepository:
		return "the remote path must be a GitHub repository OWNER/REPO.git"
	}
	return ErrGitTransportRefused.Error()
}

func isPlainASCIIAlnum(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

var reSSHOptionName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9]{0,63}$`)

// sshOptionName returns the option name of an -o argument ("Key=Value",
// "Key Value") when it is a plain OpenSSH option name, else "".
func sshOptionName(arg string) string {
	key := strings.TrimSpace(arg)
	if i := strings.IndexAny(key, "= \t"); i >= 0 {
		key = key[:i]
	}
	if reSSHOptionName.MatchString(key) {
		return key
	}
	return ""
}

func gitTransportRefused(r GitTransportRefusal) error {
	return &GitTransportError{Refusal: r}
}

// gitCommandRefused types a gitgw.ParseExecCommand error other than LFS.
func gitCommandRefused(parseErr error) error {
	r := GitRefusedCommand
	if errors.Is(parseErr, gitgw.ErrInvalidRepositoryPath) {
		r = GitRefusedRepository
	}
	return &GitTransportError{Refusal: r, cause: parseErr}
}
