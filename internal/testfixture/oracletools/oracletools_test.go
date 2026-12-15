package oracletools

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestPinnedManifest(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	m, err := Load(func(string) string { return "" }, wd)
	if err != nil {
		t.Fatal(err)
	}
	// Every pattern the tests read compiles as a Go regexp, and every tool
	// a conformance test names is present.
	for _, name := range []string{"aws", "hcloud", "terraform", "gh", "ssh", "git", "node", "cf"} {
		tool, err := m.Tool(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tool.VersionRe(); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	for _, source := range []string{"registry.terraform.io/hashicorp/aws", "registry.terraform.io/hetznercloud/hcloud"} {
		p, err := m.Provider(source)
		if err != nil || p.Version == "" || p.BinaryPath == "" {
			t.Fatalf("provider %s = %+v, %v", source, p, err)
		}
	}
	for _, name := range []string{"boto3", "botocore"} {
		if v, err := m.PythonPackage(name); err != nil || v == "" {
			t.Fatalf("Python package %s = %q, %v", name, v, err)
		}
	}
	if _, err := m.Tool("nope"); !errors.Is(err, ErrUnknownTool) {
		t.Fatalf("unknown tool err = %v", err)
	}
	if _, err := m.Provider("registry.terraform.io/nope/nope"); !errors.Is(err, ErrUnknownTool) {
		t.Fatalf("unknown provider err = %v", err)
	}
}

func TestManifestEnv(t *testing.T) {
	path := filepath.Join(t.TempDir(), "resolved.json")
	if err := os.WriteFile(path, []byte(`{"tools":[{"name":"git","version":"2.99.0","version_regex":"^git version 2\\.99\\.0$"}],"python_packages":{"boto3":"1.50.0"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	m, err := Load(func(k string) string {
		if k == ManifestEnv {
			return path
		}
		return ""
	}, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	tool, err := m.Tool("git")
	if err != nil {
		t.Fatal(err)
	}
	re, err := tool.VersionRe()
	if err != nil || !re.MatchString("git version 2.99.0") || re.MatchString("git version 2.99.01") {
		t.Fatalf("git pattern %q: %v", tool.VersionRegex, err)
	}
	if v, err := m.PythonPackage("boto3"); err != nil || v != "1.50.0" {
		t.Fatalf("boto3 = %q, %v", v, err)
	}
}

func TestTerraformH1(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bin")
	if err := os.WriteFile(path, []byte("provider bytes\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Computed independently from Terraform's dirhash: base64(sha256 of
	// "<sha256 hex>  <name>\n").
	got, err := TerraformH1("terraform-provider-x_v1.0.0", path)
	if err != nil || got != "h1:Y4Ook21STl1DjUAF9JOiw6+faeDFqc2rufgIZdZexDM=" {
		t.Fatalf("TerraformH1 = %q, %v", got, err)
	}
}

func TestProvisionOracleToolsFilter(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not found")
	}
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	root, err := repoRoot(wd)
	if err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(root, "scripts", "provision-oracle-tools.py")

	// Build a minimal tar.gz archive in cache_dir so the provisioner verifies
	// its SHA-256 and extracts only the selected tool with zero network access.
	var archiveBuf bytes.Buffer
	gzw := gzip.NewWriter(&archiveBuf)
	tw := tar.NewWriter(gzw)
	body := []byte("#!/bin/sh\necho 'gh version 2.107.0 (test)'\n")
	if err := tw.WriteHeader(&tar.Header{
		Name: "gh_2.107.0_linux_amd64/bin/gh",
		Mode: 0o755,
		Size: int64(len(body)),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(body); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gzw.Close(); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(archiveBuf.Bytes())
	hexSum := hex.EncodeToString(sum[:])

	tmp := t.TempDir()
	cacheDir := filepath.Join(tmp, "cache")
	if err := os.MkdirAll(cacheDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cachedPkg := filepath.Join(cacheDir, "gh-2.107.0-"+hexSum[:16]+".pkg")
	if err := os.WriteFile(cachedPkg, archiveBuf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}

	manifest := map[string]any{
		"schema_version": 1,
		"platform":       "linux/amd64",
		"tools": []map[string]any{
			{
				"name":          "gh",
				"version":       "2.107.0",
				"platform":      "linux/amd64",
				"url":           "https://invalid.example.test/gh.tar.gz",
				"sha256":        hexSum,
				"archive_type":  "tar.gz",
				"binary_path":   "gh_2.107.0_linux_amd64/bin/gh",
				"version_args":  []string{"--version"},
				"version_regex": `^gh version 2\.107\.0 \(`,
			},
			{
				"name":          "other",
				"version":       "1.0.0",
				"platform":      "linux/amd64",
				"url":           "https://invalid.example.test/other.tar.gz",
				"sha256":        strings.Repeat("0", 64),
				"archive_type":  "tar.gz",
				"binary_path":   "other",
				"version_args":  []string{"--version"},
				"version_regex": `^other 1\.0\.0$`,
			},
		},
	}
	manifestBytes, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	manifestPath := filepath.Join(tmp, "manifest.json")
	if err := os.WriteFile(manifestPath, manifestBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	dest := filepath.Join(tmp, "dest")
	out, err := exec.Command(python, script, "--manifest", manifestPath, "--cache-dir", cacheDir, "--dest", dest, "--tool", "gh").CombinedOutput()
	if err != nil {
		t.Fatalf("provision --tool gh failed: %v\n%s", err, out)
	}
	if _, err := os.Stat(filepath.Join(dest, "bin", "gh")); err != nil {
		t.Fatalf("expected gh binary installed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dest, "bin", "other")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unselected tool 'other' should not be installed: %v", err)
	}

	// Unknown --tool must fail clearly before provisioning anything.
	dest2 := filepath.Join(tmp, "dest2")
	out2, err := exec.Command(python, script, "--manifest", manifestPath, "--cache-dir", cacheDir, "--dest", dest2, "--tool", "missing-tool").CombinedOutput()
	if err == nil || !strings.Contains(string(out2), "missing-tool") {
		t.Fatalf("expected unknown --tool failure naming missing-tool, got err=%v out=%q", err, out2)
	}
}
