package gwclient

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const EnvServiceCAFile = "GW_CA_FILE"

var hcloudConfigEnv = []string{"HCLOUD_TOKEN", "HCLOUD_ENDPOINT", "HCLOUD_CONTEXT", "HCLOUD_CONFIG"}

func (w HCloudWiring) settings() []string {
	settings := []string{"HCLOUD_CONFIG=/dev/null"}
	if w.token != "" {
		settings = append(settings,
			"HCLOUD_TOKEN="+w.token,
			"HCLOUD_ENDPOINT="+w.cloudEndpoint,
			"HETZNER_ENDPOINT="+w.storageEndpoint,
		)
	}
	if w.caFile != "" {
		settings = append(settings, "SSL_CERT_FILE="+w.caFile)
	}
	return settings
}

// Environ isolates the native hcloud CLI from inherited contexts, credentials
// and API endpoints, keeping its noncredential flags and environment settings.
func (w HCloudWiring) Environ(parent []string) []string {
	child := make([]string, 0, len(parent)+6)
	for _, pair := range StripBootstrapEnv(parent) {
		name, _, _ := strings.Cut(pair, "=")
		if name == "HOME" || name == "XDG_CONFIG_HOME" ||
			(name == "SSL_CERT_FILE" && w.caFile != "") ||
			slices.Contains(hcloudConfigEnv, name) || strings.HasPrefix(name, "HETZNER_") {
			continue
		}
		child = append(child, pair)
	}
	// An empty config that also discards native config writes. Set it
	// explicitly because hcloud can resolve its default home via os/user.
	child = append(child, "HOME=/proc/self/fd", "XDG_CONFIG_HOME=/proc/self/fd")
	return append(child, w.settings()...)
}

func (w HCloudWiring) shellScript() []byte {
	var b bytes.Buffer
	b.WriteString("unset")
	for _, name := range append(slices.Clone(hcloudConfigEnv), EnvClientToken, EnvClientTokenFile, EnvLegacyMCPToken) {
		fmt.Fprintf(&b, " %s", name)
	}
	// Match exported names at source time. NUL records keep credential
	// values that span multiple lines from being interpreted as names.
	b.WriteString(` || return 1
_gw_hcloud_names=$(/usr/bin/env -0 | /usr/bin/awk 'BEGIN { RS = "\0"; FS = "=" } $1 ~ /^HETZNER_[A-Za-z0-9_]*$/ { print $1 }') || return 1
while IFS= read -r _gw_hcloud_name; do
    if [ -n "$_gw_hcloud_name" ]; then unset "$_gw_hcloud_name" || return 1; fi
done <<GW_HCLOUD_UNSET
$_gw_hcloud_names
GW_HCLOUD_UNSET
unset _gw_hcloud_names _gw_hcloud_name
`)
	for _, pair := range w.settings() {
		name, value, _ := strings.Cut(pair, "=")
		fmt.Fprintf(&b, "export %s=%s || return 1\n", name, shellQuote(value))
	}
	return b.Bytes()
}

// ExportHCloud writes a fixed bearer and its environment to a new private
// file. It returns the expiry reported by the gateway for the bearer.
func ExportHCloud(ctx context.Context, opts SessionOptions, path string) (time.Time, error) {
	if err := validateCleanAbsPath(path); err != nil {
		return time.Time{}, err
	}
	dirFD, _, err := openDirNoFollow(filepath.Dir(path), true)
	if err != nil {
		return time.Time{}, err
	}
	defer syscall.Close(dirFD)
	name := filepath.Base(path)
	var stat unix.Stat_t
	if err := unix.Fstatat(dirFD, name, &stat, unix.AT_SYMLINK_NOFOLLOW); err == nil {
		return time.Time{}, errors.New("output file already exists")
	} else if !errors.Is(err, os.ErrNotExist) {
		return time.Time{}, fmt.Errorf("check output file: %w", err)
	}
	w, err := PrepareHCloud(ctx, opts)
	if err != nil {
		return time.Time{}, err
	}
	if err := ctx.Err(); err != nil {
		return time.Time{}, err
	}
	tmp, err := writeExclusiveTempAt(dirFD, ".hcloud-env.", w.shellScript())
	if err != nil {
		return time.Time{}, fmt.Errorf("stage output file: %w", err)
	}
	if err := renameNoReplaceAt(dirFD, tmp, dirFD, name); err != nil {
		_ = syscall.Unlinkat(dirFD, tmp)
		return time.Time{}, fmt.Errorf("publish output file: %w", err)
	}
	if err := syscall.Fsync(dirFD); err != nil {
		return time.Time{}, fmt.Errorf("output file was created but could not be synced: %w", err)
	}
	return w.expiresAt, nil
}

// Go on Linux reads the first available default CA file and then its CA
// directories. Only the file is replaced. SSL_CERT_DIR is inherited unchanged.
var systemCAFiles = []string{
	"/etc/ssl/certs/ca-certificates.crt",
	"/etc/pki/tls/certs/ca-bundle.crt",
	"/etc/ssl/ca-bundle.pem",
	"/etc/pki/tls/cacert.pem",
	"/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
	"/etc/ssl/cert.pem",
}

func hcloudCABundle(getenv GetenvFunc) ([]byte, error) {
	servicePath := getenv(EnvServiceCAFile)
	if servicePath == "system" {
		return nil, nil
	}
	if !filepath.IsAbs(servicePath) || filepath.Clean(servicePath) != servicePath {
		return nil, fmt.Errorf("set %s to a clean absolute CA file path or system", EnvServiceCAFile)
	}
	service, err := readCAPEM(servicePath)
	if err != nil || len(service) == 0 {
		return nil, fmt.Errorf("%s must contain a readable PEM certificate", EnvServiceCAFile)
	}
	if path := getenv("SSL_CERT_FILE"); path != "" {
		roots, err := readCAPEM(path)
		if err != nil {
			return nil, fmt.Errorf("read SSL_CERT_FILE: %w", err)
		}
		return append(roots, service...), nil
	}
	for _, path := range systemCAFiles {
		if roots, err := readCAPEM(path); err == nil {
			return append(roots, service...), nil
		}
	}
	return service, nil
}

func readCAPEM(path string) ([]byte, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("CA file must be a regular file")
	}
	const maxCABytes = 8 << 20
	data, err := io.ReadAll(io.LimitReader(f, maxCABytes+1))
	if err != nil || len(data) > maxCABytes {
		return nil, errors.New("could not read CA file within the size limit")
	}
	// Store only public certificate blocks, even if an input combines a
	// certificate and its private key in the same PEM file.
	var certs []byte
	for len(data) != 0 {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			break
		}
		if block.Type == "CERTIFICATE" && len(block.Headers) == 0 {
			if _, err := x509.ParseCertificate(block.Bytes); err == nil {
				certs = append(certs, pem.EncodeToMemory(block)...)
			}
		}
	}
	return certs, nil
}
