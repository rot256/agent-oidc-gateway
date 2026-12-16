package main

import (
	"debug/elf"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

func writeMinimalELF64(t *testing.T, path string, machine elf.Machine, withInterp bool) {
	t.Helper()
	const ehdrSize = 64
	const phdrSize = 56
	var phnum uint16
	if withInterp {
		phnum = 1
	}
	buf := make([]byte, ehdrSize+int(phnum)*phdrSize)
	copy(buf[0:4], []byte{0x7f, 'E', 'L', 'F'})
	buf[elf.EI_CLASS] = byte(elf.ELFCLASS64)
	buf[elf.EI_DATA] = byte(elf.ELFDATA2LSB)
	buf[elf.EI_VERSION] = byte(elf.EV_CURRENT)
	binary.LittleEndian.PutUint16(buf[16:18], uint16(elf.ET_EXEC))
	binary.LittleEndian.PutUint16(buf[18:20], uint16(machine))
	binary.LittleEndian.PutUint32(buf[20:24], uint32(elf.EV_CURRENT))
	if phnum > 0 {
		binary.LittleEndian.PutUint64(buf[32:40], ehdrSize) // e_phoff
		binary.LittleEndian.PutUint16(buf[54:56], phdrSize) // e_phentsize
		binary.LittleEndian.PutUint16(buf[56:58], phnum)    // e_phnum
		binary.LittleEndian.PutUint32(buf[ehdrSize:ehdrSize+4], uint32(elf.PT_INTERP))
	}
	binary.LittleEndian.PutUint16(buf[52:54], ehdrSize) // e_ehsize
	if err := os.WriteFile(path, buf, 0o755); err != nil {
		t.Fatal(err)
	}
}

func TestCheckStaticELF(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	amd64Static := filepath.Join(dir, "amd64-static")
	writeMinimalELF64(t, amd64Static, elf.EM_X86_64, false)
	if err := checkStaticELF(amd64Static, "amd64"); err != nil {
		t.Fatalf("static amd64 ELF rejected: %v", err)
	}
	if err := checkStaticELF(amd64Static, "arm64"); err == nil {
		t.Fatalf("amd64 ELF unexpectedly accepted for arm64")
	}

	arm64Static := filepath.Join(dir, "arm64-static")
	writeMinimalELF64(t, arm64Static, elf.EM_AARCH64, false)
	if err := checkStaticELF(arm64Static, "arm64"); err != nil {
		t.Fatalf("static arm64 ELF rejected: %v", err)
	}
	if err := checkStaticELF(arm64Static, "amd64"); err == nil {
		t.Fatalf("arm64 ELF unexpectedly accepted for amd64")
	}

	dynELF := filepath.Join(dir, "amd64-dynamic")
	writeMinimalELF64(t, dynELF, elf.EM_X86_64, true)
	if err := checkStaticELF(dynELF, "amd64"); err == nil {
		t.Fatalf("dynamic ELF with PT_INTERP unexpectedly accepted")
	}

	notELF := filepath.Join(dir, "not-elf")
	if err := os.WriteFile(notELF, []byte("not an elf"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := checkStaticELF(notELF, "amd64"); err == nil {
		t.Fatalf("non-ELF file unexpectedly accepted")
	}
	if err := checkStaticELF(amd64Static, "riscv64"); err == nil {
		t.Fatalf("unsupported arch unexpectedly accepted")
	}
}
