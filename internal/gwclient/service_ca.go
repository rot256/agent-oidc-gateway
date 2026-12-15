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
	"syscall"
)

const EnvServiceCAFile = "BX_CA_FILE"

var ErrServiceCAUsage = errors.New("invalid Bastion service CA")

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
	name := caBundleFilename(bundle)
	path, err := s.Workspace.writeGeneratedConfig(ctx, s.generation().ID, name, bundle)
	if err != nil && errors.Is(err, ErrWorkspaceRelocated) {
		if rerr := s.rediscoverMigratedWorkspace(ctx); rerr != nil {
			return "", rerr
		}
		return s.Workspace.writeGeneratedConfig(ctx, s.generation().ID, name, bundle)
	}
	return path, err
}

// refreshServiceCA checks whether s.Workspace.Path still matches the open
// directory descriptor after a subsequent network wait and republishes the CA
// bundle under the migrated .bx path if needed.
func (s *GatewaySession) refreshServiceCA(ctx context.Context, bundle []byte, currentPath string) (string, error) {
	if bundle == nil || currentPath == "" {
		return currentPath, nil
	}
	if err := s.Workspace.verifyPathMatchesOpenFDLocked(); err == nil {
		return currentPath, nil
	} else if !errors.Is(err, ErrWorkspaceRelocated) {
		return "", err
	}
	return s.publishServiceCA(ctx, bundle)
}

// readServiceCA reads the certificates of GW_CA_FILE; nil for "system".
func readServiceCA(getenv GetenvFunc) ([]byte, error) {
	servicePath := getenv(EnvServiceCAFile)
	if servicePath == "system" {
		return nil, nil
	}
	if validateCleanAbsPath(servicePath) != nil {
		return nil, serviceCAUsage()
	}
	service, err := readCAPEM(servicePath)
	if err != nil || len(service) == 0 {
		return nil, safeSentinel(ErrServiceCAUsage, fmt.Sprintf(": %s must contain a readable PEM certificate", EnvServiceCAFile))
	}
	return service, nil
}

// nodeExtraCABundle returns the file for Node's NODE_EXTRA_CA_CERTS, which
// Node adds to its own roots: the certificates of the agent's
// NODE_EXTRA_CA_CERTS file, if set, then Bastion service CA. nil for
// GW_CA_FILE=system, which leaves the agent's setting alone.
func nodeExtraCABundle(getenv GetenvFunc) ([]byte, error) {
	service, err := readServiceCA(getenv)
	if service == nil || err != nil {
		return nil, err
	}
	var extra []byte
	if path := getenv(envNodeExtraCAs); path != "" {
		if extra, err = readCAPEM(path); err != nil {
			return nil, fmt.Errorf("read %s: %w", envNodeExtraCAs, err)
		}
	}
	return appendServiceRoots(extra, service), nil
}

func serviceCABundle(getenv GetenvFunc) ([]byte, error) {
	service, err := readServiceCA(getenv)
	if service == nil || err != nil {
		return nil, err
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
	return safeSentinel(ErrServiceCAUsage, fmt.Sprintf(": set %s to a clean absolute CA file path or system", EnvServiceCAFile))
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
