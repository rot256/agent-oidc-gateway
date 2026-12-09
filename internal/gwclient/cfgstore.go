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
)

const (
	cfgDirName        = "cfg"
	awsConfigFilename = "aws-config"
	caBundlePrefix    = "ca-bundle-"
	caBundleSuffix    = ".pem"
	caBundleHashBytes = 16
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
// .gw/gens/<gen>/cfg/<name> (0700 dir; 0400 for aws-config, 0600 for CA
// bundles), skipping the rewrite when the existing private file already
// matches content and mode. CA bundles are named by a hash of their content so
// concurrent runs with different trust roots never overwrite each other; files
// retire with the generation.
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

	cfgFD, err := ensurePrivateSubdir(genFD, cfgDirName)
	if err != nil {
		return "", fmt.Errorf("prepare config directory for %s: %w", name, err)
	}
	defer syscall.Close(cfgFD)
	if err := syscall.Fsync(genFD); err != nil {
		return "", fmt.Errorf("fsync generation directory for %s: %w", name, err)
	}

	mode := uint32(fileModePrivate)
	if name == awsConfigFilename {
		mode = fileModeReadOnly
	}
	target := filepath.Join(w.Path, gensDirName, genID, cfgDirName, name)
	if existing, err := readPrivateFileAtMode(cfgFD, name, int64(len(content)), mode); err == nil && bytes.Equal(existing, content) {
		return target, nil
	}

	if err := writeFileAtomicAtMode(cfgFD, name, content, mode); err != nil {
		return "", fmt.Errorf("write generated config %s: %w", name, err)
	}
	return target, nil
}
