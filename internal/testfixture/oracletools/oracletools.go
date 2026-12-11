// Package oracletools tells conformance tests which versions of the oracle
// tools they run against. The tools are described by a manifest: the pinned
// scripts/oracle-tools.json for per-commit CI, or the manifest that
// scripts/provision-latest-oracle-tools.py writes for the newest tools,
// named by GW_ORACLE_MANIFEST. The pinned Python SDK oracle packages come
// from scripts/aws-oracle-requirements.txt.
package oracletools

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// ManifestEnv names the manifest describing the oracle tools under test.
// Unset, the repository's pinned scripts/oracle-tools.json applies.
const ManifestEnv = "GW_ORACLE_MANIFEST"

// ErrUnknownTool is returned for a tool or provider the manifest lacks.
var ErrUnknownTool = errors.New("tool not in oracle manifest")

// Tool is one manifest entry, with the fields the tests read.
type Tool struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	// VersionRegex matches the first line the tool prints for its version.
	VersionRegex string `json:"version_regex"`
	// Provider is a Terraform provider's source address; BinaryPath is
	// then the provider executable's file name.
	Provider   string `json:"provider"`
	BinaryPath string `json:"binary_path"`
}

// Manifest lists the oracle tools.
type Manifest struct {
	Tools []Tool `json:"tools"`
	// PythonPackages maps each Python SDK oracle package to its version.
	PythonPackages map[string]string `json:"python_packages"`
}

// Load reads the manifest ManifestEnv names, or the pinned manifest of the
// repository containing dir.
func Load(getenv func(string) string, dir string) (*Manifest, error) {
	if path := getenv(ManifestEnv); path != "" {
		return readManifest(path)
	}
	root, err := repoRoot(dir)
	if err != nil {
		return nil, err
	}
	m, err := readManifest(filepath.Join(root, "scripts", "oracle-tools.json"))
	if err != nil {
		return nil, err
	}
	if m.PythonPackages, err = readRequirements(filepath.Join(root, "scripts", "aws-oracle-requirements.txt")); err != nil {
		return nil, err
	}
	return m, nil
}

func readManifest(path string) (*Manifest, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read oracle manifest: %w", err)
	}
	var m Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("decode oracle manifest %s: %w", path, err)
	}
	return &m, nil
}

// readRequirements returns the name==version pins of a pip requirements
// file.
func readRequirements(path string) (map[string]string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read Python oracle requirements: %w", err)
	}
	pins := map[string]string{}
	for line := range strings.SplitSeq(string(raw), "\n") {
		spec, _, _ := strings.Cut(strings.TrimSpace(line), " ")
		if spec == "" || strings.HasPrefix(spec, "#") {
			continue
		}
		name, version, ok := strings.Cut(spec, "==")
		if !ok || name == "" || version == "" {
			return nil, fmt.Errorf("%s: %q is not a name==version pin", path, spec)
		}
		pins[name] = version
	}
	return pins, nil
}

func repoRoot(dir string) (string, error) {
	for d := dir; ; d = filepath.Dir(d) {
		if _, err := os.Stat(filepath.Join(d, "go.mod")); err == nil {
			return d, nil
		}
		if filepath.Dir(d) == d {
			return "", fmt.Errorf("no go.mod above %s", dir)
		}
	}
}

// Tool returns the entry named name.
func (m *Manifest) Tool(name string) (Tool, error) {
	for _, t := range m.Tools {
		if t.Name == name {
			return t, nil
		}
	}
	return Tool{}, fmt.Errorf("%w: %s", ErrUnknownTool, name)
}

// Provider returns the entry of the Terraform provider with source address
// source.
func (m *Manifest) Provider(source string) (Tool, error) {
	for _, t := range m.Tools {
		if t.Provider == source {
			return t, nil
		}
	}
	return Tool{}, fmt.Errorf("%w: provider %s", ErrUnknownTool, source)
}

// PythonPackage returns the version of a Python SDK oracle package.
func (m *Manifest) PythonPackage(name string) (string, error) {
	if v, ok := m.PythonPackages[name]; ok {
		return v, nil
	}
	return "", fmt.Errorf("%w: Python package %s", ErrUnknownTool, name)
}

// VersionRe compiles the tool's version pattern.
func (t Tool) VersionRe() (*regexp.Regexp, error) {
	if t.VersionRegex == "" {
		return nil, fmt.Errorf("oracle tool %s has no version_regex", t.Name)
	}
	return regexp.Compile(t.VersionRegex)
}

// MustTool loads the manifest for the test's working directory and returns
// the tool named name with its compiled version pattern, failing t when
// either is missing.
func MustTool(t testing.TB, name string) (Tool, *regexp.Regexp) {
	t.Helper()
	m := mustLoad(t)
	tool, err := m.Tool(name)
	if err != nil {
		t.Fatal(err)
	}
	re, err := tool.VersionRe()
	if err != nil {
		t.Fatal(err)
	}
	return tool, re
}

// MustProvider loads the manifest and returns the Terraform provider with
// source address source, failing t when it is missing.
func MustProvider(t testing.TB, source string) Tool {
	t.Helper()
	tool, err := mustLoad(t).Provider(source)
	if err != nil {
		t.Fatal(err)
	}
	if tool.Version == "" || tool.BinaryPath == "" || filepath.Base(tool.BinaryPath) != tool.BinaryPath {
		t.Fatalf("oracle provider %s needs a version and an executable file name, got %+v", source, tool)
	}
	return tool
}

// MustPythonPackage loads the manifest and returns the version of the
// Python SDK oracle package name, failing t when it is missing.
func MustPythonPackage(t testing.TB, name string) string {
	t.Helper()
	v, err := mustLoad(t).PythonPackage(name)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func mustLoad(t testing.TB) *Manifest {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	m, err := Load(os.Getenv, wd)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// TerraformH1 returns Terraform's "h1:" package hash of a provider
// directory holding only the file name with the contents of path (the
// layout of the tests' filesystem mirrors).
func TerraformH1(name, path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	file := sha256.New()
	if _, err := io.Copy(file, f); err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(hex.EncodeToString(file.Sum(nil)) + "  " + name + "\n"))
	return "h1:" + base64.StdEncoding.EncodeToString(sum[:]), nil
}
