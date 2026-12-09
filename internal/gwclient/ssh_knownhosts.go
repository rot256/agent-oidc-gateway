package gwclient

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/crypto/ssh"
)

const maxKnownHostsBytes = 256 << 10

// LoadKnownHostsCallback reads an OpenSSH known_hosts file once (nonblocking,
// regular file, bounded size) and builds a strict HostKeyCallback directly
// from those bytes without reopening the path.
//
// It requires at least one non-revoked direct host public key matching
// targetHost:targetPort before returning, rejects @cert-authority lines
// targeting the gateway (and never trusts @cert-authority or @revoked lines as
// pins), matches DNS hostnames case-insensitively and IP literals canonically,
// and ignores the underlying net.Conn RemoteAddr so CONNECT proxies cannot
// substitute host keys.
func LoadKnownHostsCallback(path, targetHost string, targetPort int) (ssh.HostKeyCallback, []string, error) {
	if path == "" {
		return nil, nil, safeError("known_hosts path is required")
	}
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, nil, safeError("known_hosts path must be a clean absolute path")
	}
	canonHost, err := CanonicalizeSSHHost(targetHost)
	if err != nil {
		return nil, nil, safeWrap("invalid SSH target host", err)
	}
	if targetPort < 1 || targetPort > 65535 {
		return nil, nil, safeError("invalid SSH target port")
	}

	// Single bounded nonblocking read of a regular file (no double-open TOCTOU).
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, safeWrap("could not open known_hosts file", err)
	}
	f := os.NewFile(uintptr(fd), path)
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		_ = f.Close()
		return nil, nil, safeWrap("could not inspect known_hosts file", err)
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG {
		_ = f.Close()
		return nil, nil, safeError("known_hosts must be a regular file")
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxKnownHostsBytes+1))
	_ = f.Close()
	if err != nil {
		return nil, nil, safeWrap("could not read known_hosts file", err)
	}
	if len(raw) > maxKnownHostsBytes {
		return nil, nil, safeError("known_hosts exceeds maximum size")
	}

	return parseKnownHostsBytes(raw, canonHost, targetPort)
}

func parseKnownHostsBytes(raw []byte, canonHost string, targetPort int) (ssh.HostKeyCallback, []string, error) {
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	scanner.Buffer(make([]byte, 0, 4096), maxKnownHostsBytes)

	var (
		validLines  int
		matchedKeys []ssh.PublicKey
		revokedKeys = make(map[string]struct{})
		lineNum     int
	)

	for scanner.Scan() {
		lineNum++
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 || line[0] == '#' {
			continue
		}
		marker, hosts, pubKey, _, _, err := ssh.ParseKnownHosts(line)
		if err != nil {
			return nil, nil, safeError(fmt.Sprintf("parse known_hosts line %d: invalid entry", lineNum))
		}
		validLines++

		switch marker {
		case "revoked":
			revokedKeys[string(pubKey.Marshal())] = struct{}{}
		case "cert-authority":
			if matchKnownHostPatterns(hosts, canonHost, targetPort) {
				return nil, nil, safeError("@cert-authority entries are not permitted for the gateway host; pin the gateway host key directly")
			}
		case "":
			if _, isCert := pubKey.(*ssh.Certificate); isCert {
				if matchKnownHostPatterns(hosts, canonHost, targetPort) {
					return nil, nil, safeError("SSH certificate entries are not permitted as gateway host pins")
				}
				continue
			}
			if matchKnownHostPatterns(hosts, canonHost, targetPort) {
				matchedKeys = append(matchedKeys, pubKey)
			}
		default:
			return nil, nil, safeError(fmt.Sprintf("parse known_hosts line %d: unsupported marker", lineNum))
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, nil, safeWrap("could not scan known_hosts file", err)
	}
	if validLines == 0 {
		return nil, nil, safeError("known_hosts contains no host key entries")
	}

	var pinnedKeys []ssh.PublicKey
	for _, k := range matchedKeys {
		if _, revoked := revokedKeys[string(k.Marshal())]; revoked {
			continue
		}
		pinnedKeys = append(pinnedKeys, k)
	}
	if len(pinnedKeys) == 0 {
		if len(matchedKeys) > 0 {
			return nil, nil, safeError("SSH host key is revoked in known_hosts")
		}
		return nil, nil, safeError("SSH host key is not pinned in known_hosts")
	}

	var algos []string
	pinnedBlobs := make([][]byte, 0, len(pinnedKeys))
	for _, k := range pinnedKeys {
		pinnedBlobs = append(pinnedBlobs, k.Marshal())
		for _, algo := range sshHostKeyAlgosFor(k) {
			if !slices.Contains(algos, algo) {
				algos = append(algos, algo)
			}
		}
	}

	cb := func(_ string, _ net.Addr, key ssh.PublicKey) error {
		if key == nil {
			return safeError("SSH server presented no host key")
		}
		if _, isCert := key.(*ssh.Certificate); isCert {
			return safeError("SSH host certificates are not accepted for pinned gateway hosts")
		}
		presented := key.Marshal()
		if _, revoked := revokedKeys[string(presented)]; revoked {
			return safeError("SSH host key is revoked in known_hosts")
		}
		for _, want := range pinnedBlobs {
			if len(presented) == len(want) && subtle.ConstantTimeCompare(presented, want) == 1 {
				return nil
			}
		}
		return safeError("SSH host key mismatch against known_hosts")
	}

	return cb, algos, nil
}

// matchKnownHostPatterns follows OpenSSH hostfile.c / match_hostname semantics
// against the complete normalized lookup name ("host" on port 22, "[host]:port"
// on non-default ports):
//   - A hashed entry ("|1|<salt>|<hash>") is valid only as a single host field
//     (no comma-separated pattern list).
//   - In an unhashed comma-separated pattern list, each wildcard pattern (* or ?)
//     is matched directly against the complete normalized lookup name (lowercased),
//     while non-wildcard literals normalize DNS case/trailing dot and IP literals.
//   - Any matching negated pattern ("!...") excludes the line regardless of
//     positive matches.
func matchKnownHostPatterns(patterns []string, canonHost string, targetPort int) bool {
	if len(patterns) == 0 {
		return false
	}
	lookupName := normalizeKnownHostTarget(canonHost, targetPort)

	// OpenSSH treats a host field starting with '|' as a single hashed host
	// entry rather than a comma-separated pattern list.
	if strings.HasPrefix(patterns[0], "|") {
		if len(patterns) != 1 {
			return false
		}
		return matchHashedKnownHost(patterns[0], lookupName)
	}

	matched := false
	for _, pat := range patterns {
		if pat == "" {
			continue
		}
		negate := false
		if strings.HasPrefix(pat, "!") {
			negate = true
			pat = pat[1:]
			if pat == "" {
				continue
			}
		}
		if !matchKnownHostSubpattern(pat, lookupName) {
			continue
		}
		if negate {
			return false
		}
		matched = true
	}
	return matched
}

func matchKnownHostSubpattern(pat, lookupName string) bool {
	// Wildcard patterns match against the complete normalized lookup name
	// (e.g. "[staging.example.test]:2222"), matching OpenSSH match_hostname.
	if strings.ContainsAny(pat, "*?") {
		return wildcardMatch(strings.ToLower(pat), lookupName)
	}
	// Non-wildcard literal: preserve canonical DNS (case-insensitive, optional
	// trailing dot) and canonical IP literal matching.
	if strings.HasPrefix(pat, "[") {
		closeIdx := strings.IndexByte(pat, ']')
		if closeIdx <= 1 || closeIdx+2 >= len(pat) || pat[closeIdx+1] != ':' {
			return false
		}
		litHost := canonicalizeKnownHostLiteral(pat[1:closeIdx])
		litPort := pat[closeIdx+2:]
		return "["+litHost+"]:"+litPort == lookupName
	}
	return canonicalizeKnownHostLiteral(pat) == lookupName
}

func canonicalizeKnownHostLiteral(host string) string {
	if addr, err := netip.ParseAddr(host); err == nil && addr.Zone() == "" {
		return addr.String()
	}
	return strings.TrimSuffix(strings.ToLower(host), ".")
}

func normalizeKnownHostTarget(canonHost string, port int) string {
	if port == 22 {
		return canonHost
	}
	return "[" + canonHost + "]:" + strconv.Itoa(port)
}

func matchHashedKnownHost(pat, lookupName string) bool {
	// Format: |1|<base64-salt>|<base64-hmac-sha1>
	if !strings.HasPrefix(pat, "|1|") {
		return false
	}
	rest := pat[len("|1|"):]
	saltB64, hashB64, ok := strings.Cut(rest, "|")
	if !ok || saltB64 == "" || hashB64 == "" || strings.Contains(hashB64, "|") {
		return false
	}
	salt, err := base64.StdEncoding.DecodeString(saltB64)
	if err != nil {
		return false
	}
	wantHash, err := base64.StdEncoding.DecodeString(hashB64)
	if err != nil || len(wantHash) != sha1.Size {
		return false
	}
	mac := hmac.New(sha1.New, salt)
	_, _ = mac.Write([]byte(lookupName))
	return hmac.Equal(mac.Sum(nil), wantHash)
}

// wildcardMatch matches str against pat byte-for-byte with OpenSSH
// match_pattern semantics ('*' matches zero or more bytes, '?' matches any
// single byte, and all other bytes are literal) in O(len(pat) * len(str))
// time without recursion.
func wildcardMatch(pat, str string) bool {
	p, s := 0, 0
	starIdx, matchIdx := -1, 0
	for s < len(str) {
		if p < len(pat) && pat[p] == '*' {
			for p < len(pat) && pat[p] == '*' {
				p++
			}
			if p == len(pat) {
				return true
			}
			starIdx = p - 1
			matchIdx = s
		} else if p < len(pat) && (pat[p] == '?' || pat[p] == str[s]) {
			p++
			s++
		} else if starIdx != -1 {
			p = starIdx + 1
			matchIdx++
			s = matchIdx
		} else {
			return false
		}
	}
	for p < len(pat) && pat[p] == '*' {
		p++
	}
	return p == len(pat)
}

func sshHostKeyAlgosFor(pub ssh.PublicKey) []string {
	if pub.Type() == ssh.KeyAlgoRSA {
		return []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256}
	}
	return []string{pub.Type()}
}
