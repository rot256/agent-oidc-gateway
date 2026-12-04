// Command gw-connect is the standard-library-only agent-side transport helper
// (§2, §3). Phase 1 ships a minimal stub; SSH proxying, `wait`, and `gw-sign`
// modes will be completed in Phase 2.
package main

import (
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const defaultSessionPath = ".gw/session"

func main() {
	var (
		gatewayHost = flag.String("host", "gateway.internal:8443", "pinned gateway host:port")
		sessionFile = flag.String("session-file", defaultSessionPath, "path to workspace session key file")
	)
	flag.Parse()

	if flag.NArg() < 1 {
		fmt.Fprintln(os.Stderr, "usage: gw-connect [-host host:port] [-session-file .gw/session] <ssh|wait|sign> [args...]")
		os.Exit(2)
	}

	mode := flag.Arg(0)
	switch mode {
	case "ssh", "wait", "sign":
		// Verify session file format early without ever printing its value.
		if _, err := readSessionKey(*sessionFile); err != nil {
			fmt.Fprintf(os.Stderr, "gw-connect: %v\n", err)
			os.Exit(1)
		}
		_ = gatewayTLSConfig(*gatewayHost)
		// TODO(phase-2): implement HTTPS_PROXY CONNECT tunnelling, SPKI pinning,
		// Authorization: Bearer <key> framing, SSH proxy, `wait <request>` long
		// polling (exit 0 on approval, 3 on expiry), and `gw-sign` SSHSIG mode.
		fmt.Fprintf(os.Stderr, "gw-connect %s: not yet implemented in phase 1\n", mode)
		os.Exit(1)
	default:
		fmt.Fprintf(os.Stderr, "gw-connect: unknown mode %q (expected ssh, wait, or sign)\n", mode)
		os.Exit(2)
	}
}

func readSessionKey(path string) (string, error) {
	cleaned := filepath.Clean(path)
	data, err := os.ReadFile(cleaned)
	if err != nil {
		return "", fmt.Errorf("read session file %q: %w", cleaned, err)
	}
	key := strings.TrimSpace(string(data))
	clear(data)
	if !strings.HasPrefix(key, "gws_") {
		return "", errors.New("session file does not contain a valid gws_ session key")
	}
	return key, nil
}

func gatewayTLSConfig(serverName string) *tls.Config {
	host := serverName
	if h, _, ok := strings.Cut(serverName, ":"); ok {
		host = h
	}
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
		ServerName:       host,
	}
}
