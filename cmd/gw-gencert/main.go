// Command gw-gencert generates a name-constrained private ECDSA root CA for
// `.internal` and signs the ECDSA leaf server certificate for the agent-facing
// gateway listener (§3). The owner status page uses an external TLS certificate (§10b).
package main

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/tlsutil"
)

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("gw-gencert", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var (
		outDir      = fs.String("out", ".", "output directory for CA and leaf PEM files")
		domain      = fs.String("domain", "internal", "permitted DNS domain constraint for the private CA")
		gatewayHost = fs.String("gateway-host", "gateway.internal", "DNS SAN for the agent-facing listener leaf certificate")
		caYears     = fs.Int("ca-years", 10, "CA certificate validity in years")
		leafYears   = fs.Int("leaf-years", 5, "leaf certificate validity in years")
		overwrite   = fs.Bool("force", false, "overwrite existing output files")
	)
	if err := fs.Parse(args); err != nil {
		return err
	}

	if strings.TrimSpace(*domain) == "" {
		return errors.New("-domain must not be empty")
	}
	if strings.TrimSpace(*gatewayHost) == "" {
		return errors.New("-gateway-host must not be empty")
	}
	if *caYears <= 0 || *leafYears <= 0 {
		return errors.New("-ca-years and -leaf-years must be positive")
	}

	if err := os.MkdirAll(*outDir, 0o700); err != nil {
		return fmt.Errorf("create output dir: %w", err)
	}

	files := []string{
		filepath.Join(*outDir, "ca.pem"),
		filepath.Join(*outDir, "ca-key.pem"),
		filepath.Join(*outDir, "gateway.pem"),
		filepath.Join(*outDir, "gateway-key.pem"),
	}
	if !*overwrite {
		for _, p := range files {
			if _, err := os.Lstat(p); err == nil {
				return fmt.Errorf("%s already exists (pass -force to overwrite)", p)
			}
		}
	}

	ca, err := tlsutil.GeneratePrivateCA(tlsutil.CAOptions{
		CommonName:          "agent-oidc-gateway-ca",
		PermittedDNSDomains: []string{strings.TrimSpace(*domain)},
		Validity:            time.Duration(*caYears) * 365 * 24 * time.Hour,
	})
	if err != nil {
		return fmt.Errorf("generate private CA: %w", err)
	}
	defer clear(ca.KeyPEM)

	gwCert, gwKey, err := ca.IssueLeafCert(tlsutil.LeafOptions{
		DNSNames: []string{strings.TrimSpace(*gatewayHost)},
		Validity: time.Duration(*leafYears) * 365 * 24 * time.Hour,
	})
	if err != nil {
		return fmt.Errorf("issue gateway leaf cert: %w", err)
	}
	defer clear(gwKey)

	writes := []struct {
		path string
		data []byte
		mode os.FileMode
	}{
		{filepath.Join(*outDir, "ca.pem"), ca.CertPEM, 0o644},
		{filepath.Join(*outDir, "ca-key.pem"), ca.KeyPEM, 0o600},
		{filepath.Join(*outDir, "gateway.pem"), gwCert, 0o644},
		{filepath.Join(*outDir, "gateway-key.pem"), gwKey, 0o600},
	}
	for _, w := range writes {
		if err := writeFileAtomic(w.path, w.data, w.mode); err != nil {
			return fmt.Errorf("write %s: %w", w.path, err)
		}
	}

	fmt.Fprintf(stdout, "wrote private CA (permitted DNS: %s) and gateway leaf certificate for %s in %s\n",
		*domain, *gatewayHost, *outDir)
	return nil
}

// writeFileAtomic writes data to a newly created O_EXCL sibling temp file with
// exact permissions (re-applied via f.Chmod regardless of umask) and renames it
// into place, avoiding symlink-following and preserving strict 0600 key modes
// even when -force overwrites a previously looser file.
func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	var suffix [12]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		return err
	}
	tmpPath := filepath.Join(dir, "."+filepath.Base(path)+".tmp-"+hex.EncodeToString(suffix[:]))
	f, err := os.OpenFile(tmpPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := f.Chmod(mode); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	ok = true
	return nil
}
