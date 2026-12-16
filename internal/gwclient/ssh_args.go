package gwclient

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
)

// SSHAction describes how bx ssh should handle a parsed command line.
type SSHAction int

const (
	// SSHActionNative passes argv unchanged to the system ssh binary.
	SSHActionNative SSHAction = iota
	// SSHActionGateway routes the selected session through Baxter.
	SSHActionGateway
	// SSHActionError rejects an invalid managed invocation.
	SSHActionError
)

// SSHInvocation is the result of classifying and validating bx ssh arguments.
type SSHInvocation struct {
	Action SSHAction
	User   string // as supplied by the caller
	Box    string // selected box for a user@host destination
	Host   string // expected gateway host, or empty to use the advertised endpoint
	// DisplayHost is the host as OpenSSH names it in its messages: the
	// destination's name lowercased (a trailing dot kept), or the
	// canonical form of an IP address.
	DisplayHost     string
	Port            int    // 0 if omitted on CLI; otherwise 1..65535
	Network         string // "ip", "ip4", or "ip6"
	SendGitProtocol bool
	Command         string
	NativeOptions   []string // validated options for the local OpenSSH process
	Subsystem       bool
	Err             error
}

// ErrSSHSubsystemRefused limits file transfer sessions to SFTP.
var ErrSSHSubsystemRefused = errors.New("Baxter supports only the sftp subsystem on a configured box")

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

// IsGatewaySSHUser reports whether user is a valid Baxter SSH username:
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

// Configured box names can contain underscores, unlike SSH endpoint names.
func canonicalSSHDestination(raw string) (string, error) {
	if name := strings.ToLower(raw); sshpolicy.ValidBoxName(name) && strings.Contains(name, "_") {
		return name, nil
	}
	return CanonicalizeSSHHost(raw)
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
		host, err := canonicalSSHDestination(hostRaw)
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
	host, err := canonicalSSHDestination(hostRaw)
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

// gatewaySSHHostSelector returns the canonical Baxter SSH selector host from
// BX_SSH_HOST (if set) or BX_ORIGIN's hostname (if set and valid).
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

// Box names take precedence over hostnames. Compare literals without DNS.
func sshBoxMatches(host string, boxes []BoxCapability) []BoxCapability {
	var matches []BoxCapability
	for _, b := range boxes {
		if host == b.Name {
			return []BoxCapability{b}
		}
		h, _, err := net.SplitHostPort(b.Host)
		if err != nil {
			continue
		}
		if canonical, err := canonicalSSHDestination(h); err == nil && host == canonical {
			matches = append(matches, b)
		}
	}
	return matches
}

func selectSSHBox(matches []BoxCapability, port int) (string, error) {
	var name string
	for _, b := range matches {
		if port != 0 {
			_, raw, _ := net.SplitHostPort(b.Host)
			if p, err := parseSSHPort(raw); err != nil || p != port {
				continue
			}
		}
		if name != "" {
			return "", errors.New("multiple SSH boxes match this host; use a box name")
		}
		if !sshpolicy.ValidBoxName(b.Name) {
			return "", errors.New("Baxter advertised an invalid SSH box name")
		}
		name = b.Name
	}
	if name == "" {
		return "", errors.New("no configured box matches the requested SSH port")
	}
	return name, nil
}

// ClassifySSHArgs parses OpenSSH options, including -l as used by rsync.
// Only an ordinary user@host destination needs the agent's box catalog.
// Queries, bare aliases and explicit gateway destinations are resolved offline.
func ClassifySSHArgs(args []string, getenv GetenvFunc, loadBoxes func() ([]BoxCapability, error)) SSHInvocation {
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

	dest := parseSSHDestination(destRaw)
	user := effectiveSSHUser(preOpts, dest.user, postOpts)
	if !dest.ok || user == "" {
		return SSHInvocation{Action: SSHActionNative}
	}

	explicit := false
	if IsGatewaySSHUser(user) {
		host, err := gatewaySSHHostSelector(getenv)
		if err != nil {
			return SSHInvocation{Action: SSHActionError, Err: err}
		}
		explicit = dest.host == host
	}
	var matches []BoxCapability
	if !explicit {
		if loadBoxes == nil {
			return SSHInvocation{Action: SSHActionNative}
		}
		boxes, err := loadBoxes()
		if err != nil {
			return SSHInvocation{Action: SSHActionError, Err: err}
		}
		matches = sshBoxMatches(dest.host, boxes)
		if len(matches) == 0 {
			return SSHInvocation{Action: SSHActionNative}
		}
		if !sshpolicy.ValidAccountName(user) {
			return SSHInvocation{Action: SSHActionError, Err: errors.New("invalid SSH box account")}
		}
	}

	// Once matched, never retry natively, even for an invalid account or port.
	if dest.hasURIParams {
		return SSHInvocation{
			Action: SSHActionError,
			Err:    errors.New("URI connection parameters are not supported in Baxter mode"),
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

	network := "ip"
	var effectivePort int
	var sendGitProtocol, subsystem bool
	var nativeOptions []string
	boxSession := !explicit || (user != "git" && user != "sign")

	validateOpt := func(opt sshParsedOption) error {
		switch opt.flag {
		case '4':
			network = "ip4"
		case '6':
			network = "ip6"
		case 's':
			subsystem = true
		case 't', 'T', 'a', 'x', 'q', 'v', 'C', 'n':
			if !boxSession && opt.flag != 'T' {
				return fmt.Errorf("unsupported Baxter flag -%c", opt.flag)
			}
			nativeOptions = append(nativeOptions, "-"+string(opt.flag))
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
			if boxSession {
				// Only the fixed, restrictive options emitted by scp and sftp.
				switch strings.ToLower(opt.arg) {
				case "permitlocalcommand=no", "clearallforwardings=yes", "remotecommand=none", "requesttty=no", "controlmaster=no", "forwardagent=no", "batchmode=yes":
					nativeOptions = append(nativeOptions, "-o", opt.arg)
					return nil
				}
			}
			if !isSendEnvGitProtocol(opt.arg) {
				return errors.New("unsupported Baxter -o option")
			}
			if !explicit || user != "git" {
				return errors.New("-o SendEnv=GIT_PROTOCOL is only supported for git@")
			}
			sendGitProtocol = true
		case 'l':
			// Already resolved by effectiveSSHUser.
		default:
			return fmt.Errorf("unsupported Baxter flag -%c", opt.flag)
		}
		return nil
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
	if subsystem && (!boxSession || cmd != "sftp") {
		return SSHInvocation{Action: SSHActionError, Err: ErrSSHSubsystemRefused}
	}
	if strings.TrimSpace(cmd) == "" && (len(cmdArgs) != 0 || !boxSession) {
		return SSHInvocation{Action: SSHActionError, Err: errors.New("expected a nonempty SSH command")}
	}

	var box string
	if !explicit {
		var err error
		box, err = selectSSHBox(matches, effectivePort)
		if err != nil {
			return SSHInvocation{Action: SSHActionError, Err: err}
		}
		// The requested port belongs to the box, not the Baxter listener.
		dest.host, effectivePort = defaultGetenv(getenv)(EnvSSHHost), 0
	}
	return SSHInvocation{
		Action:          SSHActionGateway,
		User:            user,
		Box:             box,
		Host:            dest.host,
		DisplayHost:     dest.displayHost,
		Port:            effectivePort,
		Network:         network,
		SendGitProtocol: sendGitProtocol,
		Command:         cmd,
		NativeOptions:   nativeOptions, Subsystem: subsystem,
	}
}
