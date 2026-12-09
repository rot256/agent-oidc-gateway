//go:build ignore

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
)

const tsVersion = "5.8.3"

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "ts/gen.go: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	// npx --package does not support an SRI integrity flag; pin exact version.
	cmd := exec.Command("npx", "--yes", "--package=typescript@"+tsVersion, "--", "tsc", "-p", filepath.Join("ts", "tsconfig.json"))
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("compile TypeScript: %w", err)
	}

	tsCfg, err := os.ReadFile(filepath.Join("ts", "tsconfig.json"))
	if err != nil {
		return err
	}

	for _, name := range []string{"countdown", "swipe-revoke"} {
		tsFile := filepath.Join("ts", name+".ts")
		jsFile := name + ".js"
		tsSrc, err := os.ReadFile(tsFile)
		if err != nil {
			return err
		}
		srcSum := sha256.New()
		srcSum.Write(tsSrc)
		srcSum.Write(tsCfg)
		srcHash := hex.EncodeToString(srcSum.Sum(nil))

		body, err := os.ReadFile(jsFile)
		if err != nil {
			return err
		}
		body = bytes.ReplaceAll(body, []byte("\r\n"), []byte("\n"))
		outSum := sha256.Sum256(body)
		outHash := hex.EncodeToString(outSum[:])

		header := fmt.Sprintf("// Code generated from ts/%s.ts (src:sha256:%s out:sha256:%s); DO NOT EDIT.\n", name, srcHash, outHash)
		out := append([]byte(header), body...)

		tmp := jsFile + ".tmp"
		if err := os.WriteFile(tmp, out, 0o644); err != nil {
			return err
		}
		if err := os.Rename(tmp, jsFile); err != nil {
			return err
		}
	}
	return nil
}
