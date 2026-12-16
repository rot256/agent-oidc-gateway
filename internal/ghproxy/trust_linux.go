package ghproxy

import (
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// Keep the public CA in a sealed anonymous file. No writable directory is
// used for trust, even when multiple agents run under the same Unix UID.
func (p *Invocation) setupTrust(pem []byte) error {
	fd, err := unix.MemfdCreate("bx-github-ca", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)
	if err != nil {
		return fmt.Errorf("create proxy CA: %w", err)
	}
	p.trustFile = os.NewFile(uintptr(fd), "bx-github-ca")
	if _, err := p.trustFile.Write(pem); err != nil {
		return err
	}
	if _, err := unix.FcntlInt(p.trustFile.Fd(), unix.F_ADD_SEALS, unix.F_SEAL_WRITE|unix.F_SEAL_GROW|unix.F_SEAL_SHRINK|unix.F_SEAL_SEAL); err != nil {
		return fmt.Errorf("seal proxy CA: %w", err)
	}
	p.CAPath = fmt.Sprintf("/proc/%d/fd/%d", os.Getpid(), fd)
	return nil
}

// ChildCAPath points to the first descriptor after stdin, stdout and stderr.
// The child can open it even when bx is non-dumpable.
const ChildCAPath = "/proc/self/fd/3"

func (p *Invocation) ChildFiles() []*os.File { return []*os.File{p.trustFile} }
