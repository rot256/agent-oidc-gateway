package gwclient

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
)

// SSHAction describes how gw ssh should handle a parsed command line.
type SSHAction int

const (
	// SSHActionNative passes argv unchanged to the system ssh binary offline.
	SSHActionNative SSHAction = iota
	// SSHActionGateway runs the native Go SSH client against the gateway.
	SSHActionGateway
	// SSHActionError rejects an invalid gateway-targeted invocation with exit 255
	// before any session open, capabilities fetch, certificate mint, or dial.
	SSHActionError
)

// SSHInvocation is the result of classifying and validating gw ssh arguments.
type SSHInvocation struct {
	Action SSHAction
	User   string
	Host   string // canonicalized DNS name or IP literal
	// DisplayHost is the host as OpenSSH names it in its messages: the
	// destination's name lowercased (a trailing dot kept), or the
	// canonical form of an IP address.
	DisplayHost     string
	Port            int    // 0 if omitted on CLI; otherwise 1..65535
	Network         string // "tcp", "tcp4", or "tcp6"
	SendGitProtocol bool
	Command         string
	Err             error
}

// ErrSSHSubsystemRefused is returned for -s (a subsystem such as sftp, which
// scp and sftp use) on a gateway destination: the gateway runs commands only.
var ErrSSHSubsystemRefused = errors.New("subsystems such as sftp (used by scp and sftp) are not supported through the gateway; copy files with rsync -e 'gw ssh' or tar over gw ssh")

type sshParsedOption struct {
	flag      byte
	arg       string
	hasArg    bool
	afterHost bool
}

var sshDNSLabelRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// isSSHBoolFlag matches OpenSSH 10.6p2 boolean short options (no operand).
func isSSHBoolFlag(ch byte) bool {
	switch ch {
	case '1', '2', '4', '6', 'A', 'a', 'C', 'f', 'G', 'g', 'K', 'k',
		'M', 'N', 'n', 'q', 's', 'T', 't', 'V', 'v', 'X', 'x', 'Y', 'y', 'Z':
		return true
	default:
		return false
	}
}

// isSSHArgFlag matches OpenSSH 10.6p2 short options that take an operand.
func isSSHArgFlag(ch byte) bool {
	switch ch {
	case 'B', 'b', 'c', 'D', 'E', 'e', 'F', 'I', 'i', 'J', 'L', 'l',
		'm', 'O', 'o', 'P', 'p', 'Q', 'R', 'S', 'W', 'w':
		return true
	default:
		return false
	}
}

// CanonicalizeSSHHost validates and normalizes a DNS hostname or IP address
// (without port, scheme, brackets, whitespace, or IPv6 zone).
func CanonicalizeSSHHost(raw string) (string, error) {
	if raw == "" || raw != strings.TrimSpace(raw) {
		return "", errors.New("SSH host must be a non-empty hostname or IP address")
	}
	if strings.ContainsAny(raw, " \t\r\n/@:[]") {
		// Allow raw IPv6 literals (contain ':'), reject brackets/zones/etc.
		if !strings.Contains(raw, ":") || strings.ContainsAny(raw, " \t\r\n/@[]%") {
			return "", errors.New("SSH host must be a hostname or IP address without port, scheme, or brackets")
		}
	}
	if addr, err := netip.ParseAddr(raw); err == nil {
		if addr.Zone() != "" {
			return "", errors.New("SSH host must not include an IPv6 zone")
		}
		return addr.String(), nil
	}
	if strings.Contains(raw, ":") {
		return "", errors.New("SSH host is not a valid IPv6 address")
	}
	lower := strings.TrimSuffix(strings.ToLower(raw), ".")
	if lower == "" || len(lower) > 253 {
		return "", errors.New("SSH host is not a valid hostname")
	}
	for _, label := range strings.Split(lower, ".") {
		if !sshDNSLabelRe.MatchString(label) {
			return "", errors.New("SSH host is not a valid hostname")
		}
	}
	return lower, nil
}

// IsGatewaySSHUser reports whether user is a valid gateway SSH username:
// "git", "sign", or "<box>+<account>".
func IsGatewaySSHUser(user string) bool {
	if user == "git" || user == "sign" {
		return true
	}
	box, account, hasPlus := strings.Cut(user, "+")
	if !hasPlus || strings.Contains(account, "+") {
		return false
	}
	return sshpolicy.ValidBoxName(box) && sshpolicy.ValidAccountName(account)
}

// parseSSHPort parses a numeric TCP port (1..65535), accepting leading zeros
// such as "0022" like OpenSSH a2port. Service names (e.g. "ssh") are not
// resolved from host tables.
func parseSSHPort(raw string) (int, error) {
	if raw == "" {
		return 0, errors.New("invalid SSH port (must be a number between 1 and 65535)")
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < '0' || raw[i] > '9' {
			return 0, errors.New("invalid SSH port (must be a number between 1 and 65535)")
		}
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 || n > 65535 {
		return 0, errors.New("invalid SSH port (must be a number between 1 and 65535)")
	}
	return n, nil
}

type parsedSSHDest struct {
	user         string
	host         string
	displayHost  string
	port         int
	badPort      bool
	isURI        bool
	hasURIParams bool
	ok           bool
}

func parseSSHDestination(dest string) parsedSSHDest {
	if dest == "" {
		return parsedSSHDest{}
	}
	if strings.HasPrefix(dest, "ssh://") {
		rest := dest[len("ssh://"):]
		// OpenSSH accepts an optional single trailing slash on ssh:// URIs.
		rest = strings.TrimSuffix(rest, "/")
		if rest == "" || strings.ContainsAny(rest, "/?# \t\r\n") {
			return parsedSSHDest{}
		}
		var user, hostport string
		var hasURIParams bool
		if idx := strings.IndexByte(rest, '@'); idx >= 0 {
			rawUser := rest[:idx]
			hostport = rest[idx+1:]
			if rawUser == "" || hostport == "" || strings.Contains(hostport, "@") {
				return parsedSSHDest{}
			}
			// OpenSSH parse_uri strips ";params" from userinfo and form-decodes
			// the username (so literal '+' decodes to ' ', while "%2B" decodes to '+').
			if semi := strings.IndexByte(rawUser, ';'); semi >= 0 {
				hasURIParams = true
				rawUser = rawUser[:semi]
			}
			if rawUser == "" {
				return parsedSSHDest{}
			}
			decodedUser, err := url.QueryUnescape(rawUser)
			if err != nil || decodedUser == "" {
				return parsedSSHDest{}
			}
			user = decodedUser
		} else {
			hostport = rest
		}
		var hostRaw string
		var port int
		var badPort bool
		if strings.HasPrefix(hostport, "[") {
			closeIdx := strings.IndexByte(hostport, ']')
			if closeIdx <= 1 {
				return parsedSSHDest{}
			}
			hostRaw = hostport[1:closeIdx]
			addr, err := netip.ParseAddr(hostRaw)
			if err != nil || !addr.Is6() || addr.Zone() != "" {
				return parsedSSHDest{}
			}
			tail := hostport[closeIdx+1:]
			if tail != "" {
				if !strings.HasPrefix(tail, ":") {
					return parsedSSHDest{}
				}
				p, err := parseSSHPort(tail[1:])
				if err != nil {
					badPort = true
				} else {
					port = p
				}
			}
			return parsedSSHDest{
				user:         user,
				host:         addr.String(),
				displayHost:  addr.String(),
				port:         port,
				badPort:      badPort,
				isURI:        true,
				hasURIParams: hasURIParams,
				ok:           true,
			}
		}
		if idx := strings.IndexByte(hostport, ':'); idx >= 0 {
			if strings.IndexByte(hostport[idx+1:], ':') >= 0 {
				return parsedSSHDest{}
			}
			hostRaw = hostport[:idx]
			p, err := parseSSHPort(hostport[idx+1:])
			if err != nil {
				badPort = true
			} else {
				port = p
			}
		} else {
			hostRaw = hostport
		}
		host, err := CanonicalizeSSHHost(hostRaw)
		if err != nil {
			return parsedSSHDest{}
		}
		return parsedSSHDest{
			user:         user,
			host:         host,
			displayHost:  openSSHDisplayHost(hostRaw, host),
			port:         port,
			badPort:      badPort,
			isURI:        true,
			hasURIParams: hasURIParams,
			ok:           true,
		}
	}

	var user, hostRaw string
	if idx := strings.LastIndexByte(dest, '@'); idx >= 0 {
		user = dest[:idx]
		hostRaw = dest[idx+1:]
		if user == "" || hostRaw == "" {
			return parsedSSHDest{}
		}
	} else {
		hostRaw = dest
	}
	host, err := CanonicalizeSSHHost(hostRaw)
	if err != nil {
		return parsedSSHDest{}
	}
	return parsedSSHDest{
		user:        user,
		host:        host,
		displayHost: openSSHDisplayHost(hostRaw, host),
		ok:          true,
	}
}

// openSSHDisplayHost returns the host as OpenSSH names it in its messages
// ("Connection to <host> closed by remote host.", "<user>@<host>:
// Permission denied"): an IP address in canonical form, any other name
// lowercased but otherwise as given.
func openSSHDisplayHost(raw, canonical string) string {
	if _, err := netip.ParseAddr(raw); err == nil {
		return canonical
	}
	return strings.ToLower(raw)
}

func parseSSHOptLoop(args []string, start int, afterHost bool) (opts []sshParsedOption, next int, sawEndOfOpts bool, isQuery bool, parseErr bool) {
	i := start
	for i < len(args) {
		a := args[i]
		if a == "--" {
			return opts, i + 1, true, isQuery, false
		}
		if len(a) < 2 || a[0] != '-' {
			return opts, i, false, isQuery, false
		}
		for j := 1; j < len(a); j++ {
			ch := a[j]
			if ch == 'V' {
				// OpenSSH prints version and exits immediately when -V is encountered.
				return opts, i + 1, false, true, false
			}
			if isSSHBoolFlag(ch) {
				// -G prints the configuration and -Z the public keys it
				// would try; both exit without connecting.
				if ch == 'G' || ch == 'Z' {
					isQuery = true
				}
				opts = append(opts, sshParsedOption{flag: ch, afterHost: afterHost})
				continue
			}
			if isSSHArgFlag(ch) {
				var val string
				if j+1 < len(a) {
					val = a[j+1:]
				} else if i+1 < len(args) {
					i++
					val = args[i]
				} else {
					return opts, i + 1, false, isQuery, true
				}
				if ch == 'Q' {
					isQuery = true
				}
				opts = append(opts, sshParsedOption{flag: ch, arg: val, hasArg: true, afterHost: afterHost})
				break
			}
			return opts, i + 1, false, isQuery, true
		}
		i++
	}
	return opts, i, false, isQuery, false
}

// effectiveSSHUser returns the login user as OpenSSH picks it: the first
// value set wins, and options before the destination are read before it.
func effectiveSSHUser(preOpts []sshParsedOption, destUser string, postOpts []sshParsedOption) string {
	for _, opt := range preOpts {
		if opt.flag == 'l' {
			return opt.arg
		}
	}
	if destUser != "" {
		return destUser
	}
	for _, opt := range postOpts {
		if opt.flag == 'l' {
			return opt.arg
		}
	}
	return ""
}

// gatewaySSHHostSelector returns the canonical gateway SSH selector host from
// GW_SSH_HOST (if set) or GW_ORIGIN's hostname (if set and valid).
func gatewaySSHHostSelector(getenv GetenvFunc) (string, error) {
	getenv = defaultGetenv(getenv)
	if raw := getenv(EnvSSHHost); raw != "" {
		host, err := CanonicalizeSSHHost(raw)
		if err != nil {
			return "", safeWrap(fmt.Sprintf("%s is invalid", EnvSSHHost), err)
		}
		return host, nil
	}
	origin, err := LoadOrigin(getenv)
	if err != nil {
		return "", nil
	}
	return CanonicalizeSSHHost(origin.Host)
}

func isSendEnvGitProtocol(raw string) bool {
	s := strings.TrimSpace(raw)
	if s == "" {
		return false
	}
	// OpenSSH -o accepts "Key=Value", "Key = Value", or "Key Value".
	var key, val string
	if eqIdx := strings.IndexByte(s, '='); eqIdx >= 0 {
		wsIdx := strings.IndexAny(s, " \t")
		if wsIdx >= 0 && wsIdx < eqIdx {
			if strings.TrimSpace(s[wsIdx:eqIdx]) == "" {
				key = strings.TrimSpace(s[:eqIdx])
				val = strings.TrimSpace(s[eqIdx+1:])
			} else {
				key = s[:wsIdx]
				val = strings.TrimSpace(s[wsIdx+1:])
			}
		} else {
			key = strings.TrimSpace(s[:eqIdx])
			val = strings.TrimSpace(s[eqIdx+1:])
		}
	} else if wsIdx := strings.IndexAny(s, " \t"); wsIdx >= 0 {
		key = s[:wsIdx]
		val = strings.TrimSpace(s[wsIdx+1:])
	} else {
		return false
	}
	return strings.EqualFold(key, "SendEnv") && val == "GIT_PROTOCOL"
}

// ClassifySSHArgs parses args using OpenSSH 10.6p2's option grammar (clustered
// flags, attached/detached operands, "--", ssh:// URIs, and post-host options)
// and routes invocations according to the explicit destination rule:
//
//   - Offline queries (-V, -Q, -G, -Z), pre-host parse errors, missing
//     destinations, foreign users, bare hosts/aliases, and destinations whose
//     literal host is not the gateway SSH host (GW_SSH_HOST or GW_ORIGIN host)
//     go to native ssh unchanged.
//   - Literal gateway destinations (<user>@<gateway-host> or
//     ssh://<user>@<gateway-host>[:port] with user git, sign, or
//     <box>+<account>) run in gateway mode with the explicit option subset
//     (-4, -6, -T, -l, -p, and -o SendEnv=GIT_PROTOCOL for git@); any other
//     option (including -F, -J, or unsupported -o) or missing/blank command
//     fails locally with exit 255 before any gateway contact.
//
// The user is chosen as OpenSSH chooses it: the first of a -l before the
// destination, the destination's user, and a -l after the destination. So
// rsync's remote shell call, `-l <box>+<account> <host> rsync --server ...`,
// runs in gateway mode.
func ClassifySSHArgs(args []string, getenv GetenvFunc) SSHInvocation {
	// Pass 1: options before destination.
	preOpts, idx, sawEndOfOpts, preQuery, preErr := parseSSHOptLoop(args, 0, false)
	if preQuery || preErr || idx >= len(args) {
		return SSHInvocation{Action: SSHActionNative}
	}

	destRaw := args[idx]
	idx++

	// Pass 2: OpenSSH runs a second getopt loop for options immediately after
	// destination, unless "--" terminated Pass 1 before destination.
	var postOpts []sshParsedOption
	var postQuery, postErr bool
	if !sawEndOfOpts && idx < len(args) {
		postOpts, idx, _, postQuery, postErr = parseSSHOptLoop(args, idx, true)
		if postQuery {
			return SSHInvocation{Action: SSHActionNative}
		}
	}

	// Decide foreign-user / non-literal-destination passthrough before reading
	// gateway configuration so irrelevant GW_SSH_HOST errors never block
	// ordinary foreign invocations.
	dest := parseSSHDestination(destRaw)
	user := effectiveSSHUser(preOpts, dest.user, postOpts)
	if !dest.ok || user == "" || !IsGatewaySSHUser(user) {
		return SSHInvocation{Action: SSHActionNative}
	}

	selectorHost, selectorErr := gatewaySSHHostSelector(getenv)
	if selectorErr != nil {
		return SSHInvocation{
			Action: SSHActionError,
			Err:    selectorErr,
		}
	}
	if selectorHost == "" || dest.host != selectorHost {
		return SSHInvocation{Action: SSHActionNative}
	}

	// Literal gateway destination matched. Reject URI parameters, post-host
	// parse errors, bad ports, unsupported flags, and blank commands before any
	// session open, capabilities call, certificate mint, or dial.
	if dest.hasURIParams {
		return SSHInvocation{
			Action: SSHActionError,
			Err:    errors.New("URI connection parameters are not supported in gateway mode"),
		}
	}
	if postErr {
		return SSHInvocation{
			Action: SSHActionError,
			Err:    errors.New("invalid SSH option after destination"),
		}
	}
	if dest.badPort {
		return SSHInvocation{
			Action: SSHActionError,
			Err:    errors.New("invalid port in SSH destination URI"),
		}
	}

	network := "tcp"
	var effectivePort int
	var sendGitProtocol bool

	validateOpt := func(opt sshParsedOption) error {
		switch opt.flag {
		case '4':
			network = "tcp4"
		case '6':
			network = "tcp6"
		case 'T':
			// Accepted no-op; gateway mode never allocates a PTY.
		case 'p':
			// OpenSSH parses and uses only the first port specified (pre-host
			// -p beats URI port, URI port beats post-host -p).
			if effectivePort == 0 {
				p, err := parseSSHPort(opt.arg)
				if err != nil {
					return errors.New("invalid port value for -p (use a number between 1 and 65535)")
				}
				effectivePort = p
			}
		case 'o':
			if !isSendEnvGitProtocol(opt.arg) {
				return errors.New("unsupported gateway -o option (only SendEnv=GIT_PROTOCOL is supported for git@)")
			}
			if user != "git" {
				return errors.New("-o SendEnv=GIT_PROTOCOL is only supported for git@")
			}
			sendGitProtocol = true
		case 'l':
			// Already resolved by effectiveSSHUser.
		default:
			return fmt.Errorf("unsupported gateway flag -%c", opt.flag)
		}
		return nil
	}

	// -s asks for a subsystem, which is how scp and sftp move files. Say
	// that before any other option scp adds, so the reason is the one shown.
	for _, opt := range slices.Concat(preOpts, postOpts) {
		if opt.flag == 's' {
			return SSHInvocation{Action: SSHActionError, Err: ErrSSHSubsystemRefused}
		}
	}
	for _, opt := range preOpts {
		if err := validateOpt(opt); err != nil {
			return SSHInvocation{Action: SSHActionError, Err: err}
		}
	}
	if dest.port != 0 && effectivePort == 0 {
		effectivePort = dest.port
	}
	for _, opt := range postOpts {
		if err := validateOpt(opt); err != nil {
			return SSHInvocation{Action: SSHActionError, Err: err}
		}
	}

	cmdArgs := args[idx:]
	cmd := strings.Join(cmdArgs, " ")
	if len(cmdArgs) == 0 || strings.TrimSpace(cmd) == "" {
		return SSHInvocation{
			Action: SSHActionError,
			Err:    errors.New("gateway mode requires a remote command (interactive shells are not supported)"),
		}
	}

	return SSHInvocation{
		Action:          SSHActionGateway,
		User:            user,
		Host:            dest.host,
		DisplayHost:     dest.displayHost,
		Port:            effectivePort,
		Network:         network,
		SendGitProtocol: sendGitProtocol,
		Command:         cmd,
	}
}
