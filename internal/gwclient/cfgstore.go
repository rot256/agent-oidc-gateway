package gwclient

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

const (
	cfgDirName        = "cfg"
	awsConfigFilename = "aws-config"
	caBundlePrefix    = "ca-bundle-"
	caBundleSuffix    = ".pem"
	caBundleHashBytes = 16
	maxCABundleFiles  = 256
	maxCABundleBytes  = 32 << 20
)

// ErrConfigCapacityExceeded means publishing a CA bundle would exceed the
// workspace-wide file count or byte limit.
var ErrConfigCapacityExceeded = errors.New("workspace CA bundle capacity reached (256 files or 32 MiB); clean up retired generations or recreate the workspace")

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
	isBundle := isCABundleFilename(name)
	if isBundle && len(content) > maxCABundleBytes {
		return "", ErrConfigCapacityExceeded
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

	if isBundle {
		if err := w.checkCABundleCapacityLocked(genID, name, int64(len(content))); err != nil {
			return "", err
		}
	}
	if err := writeFileAtomicAtMode(cfgFD, name, content, mode); err != nil {
		return "", fmt.Errorf("write generated config %s: %w", name, err)
	}
	return target, nil
}

// checkCABundleCapacityLocked reserves room for the incoming CA bundle across
// the workspace, including bundles still held by retired generations. The
// exclusive workspace lock keeps accounting and publication ordered.
func (w *Workspace) checkCABundleCapacityLocked(genID, name string, size int64) error {
	gensFD, err := openPrivateSubdir(w.dirFD, gensDirName)
	if err != nil {
		return err
	}
	remainingFiles := maxCABundleFiles - 1
	remainingBytes := maxCABundleBytes - size
	return visitConfigDir(gensFD, gensDirName, func(fd int, entry string) error {
		if validateGenerationID(entry) != nil {
			return nil
		}
		genFD, err := openPrivateSubdir(fd, entry)
		if err != nil {
			return err
		}
		cfgFD, err := openPrivateSubdir(genFD, cfgDirName)
		_ = syscall.Close(genFD)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}

		return visitConfigDir(cfgFD, cfgDirName, func(fd int, bundle string) error {
			if !isCABundleFilename(bundle) || (entry == genID && bundle == name) {
				return nil
			}
			var st unix.Stat_t
			if err := unix.Fstatat(fd, bundle, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
				return fmt.Errorf("stat CA bundle %s: %w", bundle, err)
			}
			if st.Mode&unix.S_IFMT != unix.S_IFREG {
				return rejectPath("%s must be a regular file", bundle)
			}
			if remainingFiles == 0 || st.Size > remainingBytes {
				return ErrConfigCapacityExceeded
			}
			remainingFiles--
			remainingBytes -= st.Size
			return nil
		})
	})
}

// visitConfigDir takes ownership of fd and reads directory entries in batches.
func visitConfigDir(fd int, name string, visit func(fd int, entry string) error) error {
	dir := os.NewFile(uintptr(fd), name)
	defer dir.Close()
	for {
		entries, err := dir.ReadDir(32)
		for _, entry := range entries {
			if err := visit(fd, entry.Name()); err != nil {
				return err
			}
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("read %s directory: %w", name, err)
		}
	}
}
