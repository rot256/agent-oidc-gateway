package gwclient

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestRunRejectsDuplicateReferenceNames(t *testing.T) {
	for _, ref := range []string{"V=gwref:token/fixture@https://api.example.com", "V=gwref:raw/fixture"} {
		for _, env := range [][]string{{"V=plain", ref}, {ref, "V=plain"}, {ref, ref}} {
			if _, _, err := parseRunReferences(env); !errors.Is(err, ErrRunUsage) || !strings.Contains(err.Error(), `duplicate environment variable "V"`) {
				t.Fatalf("duplicate reference: %v", err)
			}
		}
	}
}

func TestFixedBearerCacheMigration(t *testing.T) {
	dir := filepath.Join(t.TempDir(), ".gw")
	getenv := makeMapGetenv(map[string]string{EnvDir: dir})
	ws, err := ResolveForInit(t.Context(), "", getenv)
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()
	token := "gwh_" + strings.Repeat("x", 60)
	id := strings.Repeat("a", 64)
	now := time.Now().UTC()
	old := fmt.Sprintf(`{"fixture":{"id":%q,"token":%q,"issued_at":%q,"expires_at":%q,"grants":"fixture-grants"}}`,
		id, token, now.Format(time.RFC3339), now.Add(time.Hour).Format(time.RFC3339))
	active := strings.Repeat("b", 32)
	activeDir := filepath.Join(dir, gensDirName, active)
	retiredDir := filepath.Join(dir, gensDirName, strings.Repeat("a", 32))
	for _, genDir := range []string{activeDir, retiredDir} {
		if err := os.Mkdir(genDir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := writeFileAtomicAt(ws.dirFD, currentFilename, []byte(active+"\n")); err != nil {
		t.Fatal(err)
	}
	paths := []string{
		filepath.Join(activeDir, legacyHCloudCache),
		filepath.Join(activeDir, ".tmp."+legacyHCloudCache+".interrupted"),
		filepath.Join(retiredDir, legacyHCloudCache),
	}
	for _, path := range paths {
		if err := os.WriteFile(path, []byte(old), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// Workspace discovery is what control verbs and AWS helpers use.
	// Neither provider access nor a bearer batch is needed to upgrade.
	discovered, err := DiscoverExisting(t.Context(), "", getenv)
	if err != nil {
		t.Fatal(err)
	}
	defer discovered.Close()
	for _, path := range paths {
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("legacy cache survived workspace open: %s", filepath.Base(path))
		}
	}
	fd, _, err := openDirNoFollow(activeDir, true)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(fd)
	entries, raw, err := loadFixedBearerCache(fd)
	entry := entries["hetzner/fixture"]
	if err != nil || len(entries) != 1 || entry.ID != id || !entry.reusable(now, "fixture-grants") ||
		bytes.Contains(raw, []byte(token)) {
		t.Fatalf("migration lost metadata or retained a credential: %v", err)
	}
	marker := filepath.Join(dir, bearerMigrationMarker)
	before, err := os.Stat(marker)
	if err != nil {
		t.Fatal(err)
	}
	reopened, err := DiscoverExisting(t.Context(), "", getenv)
	if err != nil {
		t.Fatal(err)
	}
	_ = reopened.Close()
	if after, err := os.Stat(marker); err != nil || !os.SameFile(before, after) {
		t.Fatal("migration marker was rewritten")
	}
}
