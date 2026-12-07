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
	"strings"
	"syscall"
)

const EnvServiceCAFile = "GW_CA_FILE"

var ErrServiceCAUsage = errors.New("invalid gateway service CA")

func (w HCloudWiring) settings() []string {
	settings := []string{"HCLOUD_CONFIG=/dev/null"}
	if w.cloudEndpoint != "" {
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
	return w.environ(parent, true)
}

func (w HCloudWiring) environ(parent []string, isolateHome bool) []string {
	child := make([]string, 0, len(parent)+6)
	for _, pair := range StripBootstrapEnv(parent) {
		name, _, _ := strings.Cut(pair, "=")
		if (isolateHome && (name == "HOME" || name == "XDG_CONFIG_HOME")) ||
			(name == "SSL_CERT_FILE" && w.caFile != "") ||
			strings.HasPrefix(name, "HCLOUD_") || strings.HasPrefix(name, "HETZNER_") {
			continue
		}
		child = append(child, pair)
	}
	// An empty config that also discards native config writes. Set it
	// explicitly because hcloud can resolve its default home via os/user.
	if isolateHome {
		child = append(child, "HOME=/proc/self/fd", "XDG_CONFIG_HOME=/proc/self/fd")
	}
	return append(child, w.settings()...)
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

func (s *GatewaySession) publishServiceCA(ctx context.Context, bundle []byte) (string, error) {
	if bundle == nil {
		return "", nil
	}
	return s.Workspace.putGeneratedConfig(ctx, s.generation().ID, "hcloud-ca", bundle, ConfigLimits{})
}

func serviceCABundle(getenv GetenvFunc) ([]byte, error) {
	servicePath := getenv(EnvServiceCAFile)
	if servicePath == "system" {
		return nil, nil
	}
	if validateCleanAbsPath(servicePath) != nil {
		return nil, serviceCAUsage()
	}
	service, err := readCAPEM(servicePath)
	if err != nil || len(service) == 0 {
		return nil, fmt.Errorf("%w: %s must contain a readable PEM certificate", ErrServiceCAUsage, EnvServiceCAFile)
	}
	if getenv("SSL_CERT_FILE") == "/dev/null" {
		return appendServiceRoots(nil, service), nil
	}
	if path := getenv("SSL_CERT_FILE"); path != "" {
		roots, err := readCAPEM(path)
		if err != nil {
			return nil, fmt.Errorf("read SSL_CERT_FILE: %w", err)
		}
		return appendServiceRoots(roots, service), nil
	}
	for _, path := range systemCAFiles {
		if roots, err := readCAPEM(path); err == nil {
			return appendServiceRoots(roots, service), nil
		}
	}
	return appendServiceRoots(nil, service), nil
}

func serviceCAUsage() error {
	return fmt.Errorf("%w: set %s to a clean absolute CA file path or system", ErrServiceCAUsage, EnvServiceCAFile)
}

func appendServiceRoots(roots, service []byte) []byte {
	for len(service) > 0 {
		block, rest := pem.Decode(service)
		cert := pem.EncodeToMemory(block)
		if !bytes.Contains(roots, cert) {
			roots = append(roots, cert...)
		}
		service = rest
	}
	return roots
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
