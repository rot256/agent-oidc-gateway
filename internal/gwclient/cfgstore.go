package gwclient

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

const (
	cfgDirName                 = "cfg"
	awsConfigFilename          = "aws-config"
	caBundlePrefix             = "ca-bundle-"
	caBundleSuffix             = ".pem"
	caBundleHashBytes          = 16
	legacyFixedBearersFilename = "fixed-bearers.json"
)

func caBundleFilename(content []byte) string {
	sum := sha256.Sum256(content)
	return caBundlePrefix + hex.EncodeToString(sum[:caBundleHashBytes]) + caBundleSuffix
}

func isCABundleFilename(name string) bool {
	mid, ok := strings.CutPrefix(name, caBundlePrefix)
	if !ok {
		return false
	}
	mid, ok = strings.CutSuffix(mid, caBundleSuffix)
	if !ok || len(mid) != caBundleHashBytes*2 {
		return false
	}
	for i := 0; i < len(mid); i++ {
		c := mid[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func isValidGeneratedConfigName(name string) bool {
	return name == awsConfigFilename || isCABundleFilename(name)
}

// writeGeneratedConfig atomically writes a generated config file inside
// .gw/gens/<gen>/cfg/<name> (0700 dir, 0600 file), skipping the rewrite when
// the existing private file already matches content. CA bundles are named by a
// hash of their content so concurrent runs with different trust roots never
// overwrite each other. Stale bundles and config files written by older gw
// versions (hcloud-ca-<digest>.cfg, aws-config-<digest>.cfg) are left in place,
// since a long-running child may still read them, and are retired with the
// generation. The legacy fixed-bearers.json holds no live state and is
// best-effort removed.
func (w *Workspace) writeGeneratedConfig(ctx context.Context, genID, name string, content []byte) (string, error) {
	if err := validateGenerationID(genID); err != nil {
		return "", err
	}
	if !isValidGeneratedConfigName(name) {
		return "", fmt.Errorf("invalid generated config filename %q", name)
	}
	lock, err := w.LockExclusiveContext(ctx)
	if err != nil {
		return "", err
	}
	defer lock.Unlock()

	current, err := w.CurrentGenerationID()
	if err != nil {
		return "", err
	}
	if current != genID {
		return "", ErrGenerationRetired
	}
	genFD, err := w.openGenerationDir(genID)
	if err != nil {
		return "", fmt.Errorf("open generation directory for %s: %w", name, err)
	}
	defer syscall.Close(genFD)

	_ = unix.Unlinkat(genFD, legacyFixedBearersFilename, 0)

	cfgFD, err := ensurePrivateSubdir(genFD, cfgDirName)
	if err != nil {
		return "", fmt.Errorf("prepare config directory for %s: %w", name, err)
	}
	defer syscall.Close(cfgFD)
	if err := syscall.Fsync(genFD); err != nil {
		return "", fmt.Errorf("fsync generation directory for %s: %w", name, err)
	}

	target := filepath.Join(w.Path, gensDirName, genID, cfgDirName, name)
	if existing, err := readPrivateFileAt(cfgFD, name, int64(len(content))); err == nil && bytes.Equal(existing, content) {
		return target, nil
	}

	if err := writeFileAtomicAt(cfgFD, name, content); err != nil {
		return "", fmt.Errorf("write generated config %s: %w", name, err)
	}
	return target, nil
}
