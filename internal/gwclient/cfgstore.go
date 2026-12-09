package gwclient

import (
	"context"
	"fmt"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"
)

const (
	cfgDirName        = "cfg"
	awsConfigFilename = "aws-config"
	serviceCAFilename = "hcloud-ca.pem"
)

// writeGeneratedConfig atomically writes one generated config file at a fixed
// path inside .gw/gens/<gen>/cfg/<name> (0700 dir, 0600 file), regenerating it
// on every run so config files never accumulate. Any legacy accumulated files
// left in cfg/ by older versions are best-effort removed without failing.
func (w *Workspace) writeGeneratedConfig(ctx context.Context, genID, name string, content []byte) (string, error) {
	if err := validateGenerationID(genID); err != nil {
		return "", err
	}
	if name != awsConfigFilename && name != serviceCAFilename {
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

	if entries, err := listDirNamesAt(cfgFD); err == nil {
		for _, entry := range entries {
			if entry == awsConfigFilename || entry == serviceCAFilename {
				continue
			}
			_ = unix.Unlinkat(cfgFD, entry, 0)
		}
	}

	if err := writeFileAtomicAt(cfgFD, name, content); err != nil {
		return "", fmt.Errorf("write generated config %s: %w", name, err)
	}
	return filepath.Join(w.Path, gensDirName, genID, cfgDirName, name), nil
}
