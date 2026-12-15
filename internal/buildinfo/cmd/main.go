// Command buildinfo validates a release tag with buildinfo.ValidReleaseTag
// or verifies static Linux ELF release binaries with debug/elf.
package main

import (
	"debug/elf"
	"fmt"
	"os"

	"github.com/rot256/agent-oidc-gateway/internal/buildinfo"
)

func main() {
	if len(os.Args) >= 4 && os.Args[1] == "check-elf" {
		arch := os.Args[2]
		for _, bin := range os.Args[3:] {
			if err := checkStaticELF(bin, arch); err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
		}
		return
	}
	if len(os.Args) != 2 || !buildinfo.ValidReleaseTag(os.Args[1]) {
		fmt.Fprintln(os.Stderr, "release tag must be a v-prefixed full semantic version accepted by buildinfo.Semver")
		os.Exit(1)
	}
}

func checkStaticELF(path, arch string) error {
	var wantMachine elf.Machine
	switch arch {
	case "amd64":
		wantMachine = elf.EM_X86_64
	case "arm64":
		wantMachine = elf.EM_AARCH64
	default:
		return fmt.Errorf("unsupported ELF arch %q", arch)
	}
	f, err := elf.Open(path)
	if err != nil {
		return fmt.Errorf("binary %s is not a valid ELF file: %w", path, err)
	}
	defer f.Close()
	if f.Class != elf.ELFCLASS64 {
		return fmt.Errorf("binary %s has ELF class %s (expected ELFCLASS64)", path, f.Class)
	}
	if f.Machine != wantMachine {
		return fmt.Errorf("binary %s has ELF machine %s (expected %s)", path, f.Machine, wantMachine)
	}
	for _, prog := range f.Progs {
		if prog.Type == elf.PT_INTERP {
			return fmt.Errorf("binary %s has a PT_INTERP segment (expected static build)", path)
		}
	}
	return nil
}
