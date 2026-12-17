package localproxy

import (
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// Trust holds the public CA for a supervised child.
type Trust struct {
	CAPath    string
	trustFile *os.File
}

// Keep the public CA in a sealed anonymous file. No writable directory is
// used for trust, even when multiple agents run under the same Unix UID.
func (p *Trust) Setup(pem []byte) error {
	fd, err := unix.MemfdCreate("bx-local-ca", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)
	if err != nil {
		return fmt.Errorf("create proxy CA: %w", err)
	}
	p.trustFile = os.NewFile(uintptr(fd), "bx-local-ca")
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

func (p *Trust) ChildFiles() []*os.File { return []*os.File{p.trustFile} }

func (p *Trust) Close() error {
	if p.trustFile == nil {
		return nil
	}
	return p.trustFile.Close()
}
