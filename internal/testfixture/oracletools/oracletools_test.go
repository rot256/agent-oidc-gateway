package oracletools

import (
	"errors"
	"os"
	"path/filepath"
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
