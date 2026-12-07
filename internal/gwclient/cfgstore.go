package gwclient

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

const (
	// MaxWorkspaceConfigFiles caps distinct generated config files across all
	// generations in a workspace. Never evicted by age/LRU.
	MaxWorkspaceConfigFiles = 256
	// MaxWorkspaceConfigBytes caps total generated config bytes across all
	// generations in a workspace (32 MiB). Never evicted by age/LRU.
	MaxWorkspaceConfigBytes int64 = 32 << 20
)

var (
	// ErrConfigCapacityExceeded is returned when publishing a new unique
	// generated config would exceed MaxWorkspaceConfigFiles or
	// MaxWorkspaceConfigBytes. Existing files are never modified or evicted.
	ErrConfigCapacityExceeded = errors.New("workspace generated config capacity reached; clean up retired generations or recreate workspace")
)

// ConfigLimits allows tests to override the default 256-file / 32 MiB caps.
type ConfigLimits struct {
	MaxFiles int
	MaxBytes int64
}

func (l ConfigLimits) effective() (int, int64) {
	maxFiles := l.MaxFiles
	if maxFiles <= 0 {
		maxFiles = MaxWorkspaceConfigFiles
	}
	maxBytes := l.MaxBytes
	if maxBytes <= 0 {
		maxBytes = MaxWorkspaceConfigBytes
	}
	return maxFiles, maxBytes
}

const awsConfigType = "aws-config"

func generatedConfigMode(name string) uint32 {
	if strings.HasPrefix(name, awsConfigType+"-") {
		return 0o400
	}
	return fileModePrivate
}

func validateConfigType(configType string) error {
	if len(configType) == 0 || len(configType) > 32 {
		return fmt.Errorf("invalid generated config type %q", configType)
	}
	for i := 0; i < len(configType); i++ {
		c := configType[i]
		isLower := c >= 'a' && c <= 'z'
		isDigit := c >= '0' && c <= '9'
		if i == 0 && !isLower && !isDigit {
			return fmt.Errorf("invalid generated config type %q", configType)
		}
		if !isLower && !isDigit && c != '-' && c != '_' {
			return fmt.Errorf("invalid generated config type %q", configType)
		}
	}
	return nil
}

// GeneratedConfigFilename returns the content-addressed filename derived from
// SHA-256 over the length-framed configType and complete serialized content.
func GeneratedConfigFilename(configType string, content []byte) (string, error) {
	if err := validateConfigType(configType); err != nil {
		return "", err
	}
	h := sha256.New()
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(configType)))
	_, _ = h.Write(lenBuf[:])
	_, _ = h.Write([]byte(configType))
	_, _ = h.Write(content)
	digest := hex.EncodeToString(h.Sum(nil))
	return configType + "-" + digest + ".cfg", nil
}

// PutGeneratedConfig stores nonsecret generated tool configuration (AWS INI,
// hcloud preferences, additive CA bundles, etc.) under
// <workspace>/gens/<genID>/cfg/<type>-<sha256>.cfg.
//
// Files are private immutable objects created via exclusive temp, fsync,
// single-syscall atomic no-clobber rename (renameat2 RENAME_NOREPLACE), and
// dir fsync so link count never exceeds 1 even on crash. Abandoned staging
// files (.tmp.*) are cleaned up under the exclusive workspace lock before
// capacity accounting. Identical files verify mode, owner, link count, and
// exact bytes and reuse the existing inode without consuming additional
// capacity.
func (w *Workspace) PutGeneratedConfig(genID, configType string, content []byte) (string, error) {
	return w.PutGeneratedConfigWithLimits(genID, configType, content, ConfigLimits{})
}

// PutGeneratedConfigWithLimits is PutGeneratedConfig with explicit workspace
// capacity limits (for testing capacity enforcement).
func (w *Workspace) PutGeneratedConfigWithLimits(genID, configType string, content []byte, limits ConfigLimits) (string, error) {
	return w.putGeneratedConfig(context.Background(), genID, configType, content, limits)
}

func (w *Workspace) putGeneratedConfig(ctx context.Context, genID, configType string, content []byte, limits ConfigLimits) (string, error) {
	if w == nil || w.dirFD < 0 {
		return "", errors.New("workspace is closed")
	}
	if err := validateGenerationID(genID); err != nil {
		return "", err
	}
	filename, err := GeneratedConfigFilename(configType, content)
	if err != nil {
		return "", err
	}
	maxFiles, maxBytes := limits.effective()
	if int64(len(content)) > maxBytes {
		return "", fmt.Errorf("%w: single config (%d bytes) exceeds limit (%d bytes)", ErrConfigCapacityExceeded, len(content), maxBytes)
	}
	absPath := filepath.Join(w.Path, gensDirName, genID, cfgDirName, filename)

	// Hold exclusive workspace lock for reuse check, abandoned temp cleanup,
	// workspace-wide capacity accounting, and single-syscall RENAME_NOREPLACE.
	exLock, err := w.LockExclusiveContext(ctx)
	if err != nil {
		return "", err
	}
	defer exLock.Unlock()

	reused, reuseErr := w.tryReuseConfigLocked(genID, filename, content)
	if reuseErr != nil {
		return "", reuseErr
	}
	if reused {
		return absPath, nil
	}

	gensFD, err := openPrivateSubdir(w.dirFD, gensDirName)
	if err != nil {
		return "", err
	}
	defer syscall.Close(gensFD)

	totalFiles, totalBytes, err := countAndCleanWorkspaceConfigsLocked(gensFD)
	if err != nil {
		return "", err
	}
	if totalFiles+1 > maxFiles || totalBytes+int64(len(content)) > maxBytes {
		return "", fmt.Errorf("%w: %d/%d files, %d/%d bytes", ErrConfigCapacityExceeded, totalFiles, maxFiles, totalBytes, maxBytes)
	}

	genFD, err := openPrivateSubdir(gensFD, genID)
	if err != nil {
		return "", err
	}
	defer syscall.Close(genFD)

	cfgFD, err := ensurePrivateSubdir(genFD, cfgDirName)
	if err != nil {
		return "", err
	}
	defer syscall.Close(cfgFD)

	tmpName, err := writeExclusiveTempAtMode(cfgFD, ".tmp.", content, generatedConfigMode(filename))
	if err != nil {
		return "", fmt.Errorf("stage generated config: %w", err)
	}

	// Single atomic RENAME_NOREPLACE never creates a second hard link.
	renErr := renameNoReplaceAt(cfgFD, tmpName, cfgFD, filename)
	if renErr != nil {
		if unlinkErr := syscall.Unlinkat(cfgFD, tmpName); unlinkErr != nil && !errors.Is(unlinkErr, syscall.ENOENT) {
			return "", fmt.Errorf("cleanup failed config staging %s: %w", tmpName, unlinkErr)
		}
		if errors.Is(renErr, syscall.EEXIST) {
			if err := verifyPrivateFileContentAtMode(cfgFD, filename, content, generatedConfigMode(filename)); err != nil {
				return "", err
			}
			return absPath, nil
		}
		return "", fmt.Errorf("publish generated config: %w", renErr)
	}

	if err := syscall.Fsync(cfgFD); err != nil {
		return "", fmt.Errorf("fsync generated config directory: %w", err)
	}
	return absPath, nil
}

func (w *Workspace) tryReuseConfigLocked(genID, filename string, expected []byte) (bool, error) {
	gensFD, err := openPrivateSubdir(w.dirFD, gensDirName)
	if err != nil {
		return false, err
	}
	defer syscall.Close(gensFD)

	genFD, err := openPrivateSubdir(gensFD, genID)
	if err != nil {
		return false, err
	}
	defer syscall.Close(genFD)

	cfgFD, err := openPrivateSubdir(genFD, cfgDirName)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	defer syscall.Close(cfgFD)

	err = verifyPrivateFileContentAtMode(cfgFD, filename, expected, generatedConfigMode(filename))
	if err == nil {
		return true, nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return false, err
}

// countAndCleanWorkspaceConfigsLocked removes any abandoned .tmp.* staging
// files left by crashed writers (safe because the caller holds the exclusive
// workspace lock) and counts all valid generated config files and bytes across
// every generation in the workspace.
func countAndCleanWorkspaceConfigsLocked(gensFD int) (files int, totalBytes int64, err error) {
	genNames, err := listDirNamesAt(gensFD)
	if err != nil {
		return 0, 0, fmt.Errorf("list generations: %w", err)
	}
	euid := uint32(os.Geteuid())
	for _, genName := range genNames {
		if validateGenerationID(genName) != nil {
			continue
		}
		genFD, err := openPrivateSubdir(gensFD, genName)
		if err != nil {
			return 0, 0, err
		}
		cfgFD, cfgErr := openPrivateSubdir(genFD, cfgDirName)
		_ = syscall.Close(genFD)
		if cfgErr != nil {
			if errors.Is(cfgErr, os.ErrNotExist) {
				continue
			}
			return 0, 0, cfgErr
		}
		entries, listErr := listDirNamesAt(cfgFD)
		if listErr != nil {
			_ = syscall.Close(cfgFD)
			return 0, 0, listErr
		}
		cleanedAny := false
		for _, entry := range entries {
			if strings.HasPrefix(entry, ".tmp.") {
				if unlinkErr := syscall.Unlinkat(cfgFD, entry); unlinkErr != nil && !errors.Is(unlinkErr, syscall.ENOENT) {
					_ = syscall.Close(cfgFD)
					return 0, 0, fmt.Errorf("remove abandoned config temp %s/%s: %w", genName, entry, unlinkErr)
				}
				cleanedAny = true
				continue
			}
			// Open with O_NONBLOCK before fstat so a FIFO cannot hang while holding the flock.
			fd, openErr := syscall.Openat(cfgFD, entry, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
			if openErr != nil {
				_ = syscall.Close(cfgFD)
				return 0, 0, rejectPath("inspect generated config %s/%s: %v", genName, entry, openErr)
			}
			var st syscall.Stat_t
			statErr := syscall.Fstat(fd, &st)
			_ = syscall.Close(fd)
			if statErr != nil {
				_ = syscall.Close(cfgFD)
				return 0, 0, statErr
			}
			if err := validatePrivateFileMode(entry, st, euid, generatedConfigMode(entry)); err != nil {
				_ = syscall.Close(cfgFD)
				return 0, 0, err
			}
			files++
			totalBytes += st.Size
		}
		if cleanedAny {
			if syncErr := syscall.Fsync(cfgFD); syncErr != nil {
				_ = syscall.Close(cfgFD)
				return 0, 0, fmt.Errorf("fsync cfg directory after temp cleanup: %w", syncErr)
			}
		}
		_ = syscall.Close(cfgFD)
	}
	return files, totalBytes, nil
}
