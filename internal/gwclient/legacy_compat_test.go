package gwclient

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/bearer"
	"golang.org/x/sys/unix"
)

func TestLegacyEnvVarFallbackAndPrecedence(t *testing.T) {
	// Every GW_* variable in LegacyEnvVars falls back with one warning per
	// variable when BX_* is unset, and BX_* wins silently when both are set.
	for _, pair := range LegacyEnvVars {
		t.Run(pair.Canonical, func(t *testing.T) {
			var warn bytes.Buffer
			base := map[string]string{pair.Legacy: "legacy-val"}
			lookup := func(k string) (string, bool) { v, ok := base[k]; return v, ok }
			getenv := WrapLegacyEnv(func(k string) string { return base[k] }, lookup, NewLegacyWarner(&warn))
			if got := getenv(pair.Canonical); got != "legacy-val" {
				t.Fatalf("getenv(%s) = %q, want legacy-val", pair.Canonical, got)
			}
			// Second lookup must not duplicate the warning.
			if got := getenv(pair.Canonical); got != "legacy-val" {
				t.Fatalf("second getenv(%s) = %q, want legacy-val", pair.Canonical, got)
			}
			if count := strings.Count(warn.String(), pair.Legacy); count != 1 {
				t.Fatalf("warnings for %s = %q (count %d), want 1", pair.Legacy, warn.String(), count)
			}
			if !strings.Contains(warn.String(), "will be removed in a later release") {
				t.Fatalf("warning missing removal notice: %q", warn.String())
			}

			// When both BX_* and GW_* are set, BX_* wins with no warning.
			warn.Reset()
			both := map[string]string{pair.Legacy: "legacy-val", pair.Canonical: "new-val"}
			lookupBoth := func(k string) (string, bool) { v, ok := both[k]; return v, ok }
			getenvBoth := WrapLegacyEnv(func(k string) string { return both[k] }, lookupBoth, NewLegacyWarner(&warn))
			if got := getenvBoth(pair.Canonical); got != "new-val" {
				t.Fatalf("both set: getenv(%s) = %q, want new-val", pair.Canonical, got)
			}
			if warn.Len() != 0 {
				t.Fatalf("both set emitted unexpected warning: %q", warn.String())
			}

			// When BX_* is explicitly set to empty string, it wins over GW_*.
			warn.Reset()
			emptyCanon := map[string]string{pair.Legacy: "legacy-val", pair.Canonical: ""}
			lookupEmpty := func(k string) (string, bool) { v, ok := emptyCanon[k]; return v, ok }
			getenvEmpty := WrapLegacyEnv(func(k string) string { return emptyCanon[k] }, lookupEmpty, NewLegacyWarner(&warn))
			if got := getenvEmpty(pair.Canonical); got != "" {
				t.Fatalf("empty canonical: getenv(%s) = %q, want empty", pair.Canonical, got)
			}
			if warn.Len() != 0 {
				t.Fatalf("empty canonical emitted unexpected warning: %q", warn.String())
			}
		})
	}

	// Idempotence: wrapping an already-wrapped GetenvFunc must not double-warn.
	var warn bytes.Buffer
	w := NewLegacyWarner(&warn)
	base := func(k string) string {
		if k == "GW_ORIGIN" {
			return "https://bastion.example"
		}
		return ""
	}
	wrappedOnce := WrapLegacyEnv(base, nil, w)
	wrappedTwice := WrapLegacyEnv(wrappedOnce, nil, w)
	if got := wrappedTwice(EnvOrigin); got != "https://bastion.example" {
		t.Fatalf("double-wrapped getenv = %q", got)
	}
	if strings.Count(warn.String(), "GW_ORIGIN") != 1 {
		t.Fatalf("double-wrapped warning count != 1: %q", warn.String())
	}

	// scrubbedBootstrapEnv lists both BX_* and GW_* bootstrap token vars.
	scrubbed := StripBootstrapEnv([]string{
		"PATH=/usr/bin",
		"BX_CLIENT_TOKEN=tok1",
		"BX_CLIENT_TOKEN_FILE=/tmp/a",
		"GW_CLIENT_TOKEN=tok2",
		"GW_CLIENT_TOKEN_FILE=/tmp/b",
		"KEEP=yes",
	})
	joined := strings.Join(scrubbed, "\n")
	for _, bad := range []string{"BX_CLIENT_TOKEN", "GW_CLIENT_TOKEN"} {
		if strings.Contains(joined, bad) {
			t.Fatalf("scrubbedBootstrapEnv retained %s: %v", bad, scrubbed)
		}
	}
	if !strings.Contains(joined, "KEEP=yes") {
		t.Fatalf("scrubbedBootstrapEnv dropped KEEP: %v", scrubbed)
	}
}

func TestLegacyDotGWDiscoveryFallbackAndBXPreference(t *testing.T) {
	gw := startTestGateway(t, time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC))
	work := t.TempDir()

	// Create a real enrolled workspace, then move it to .gw to simulate a
	// pre-rename workspace.
	res, err := Init(t.Context(), InitOptions{Cwd: work, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now})
	if err != nil {
		t.Fatal(err)
	}
	bxPath := filepath.Join(work, ".bx")
	gwPath := filepath.Join(work, ".gw")
	if err := os.Rename(bxPath, gwPath); err != nil {
		t.Fatal(err)
	}
	// Update record.json workspace_path to .gw as an older client wrote it.
	recPath := filepath.Join(gwPath, "gens", res.Generation, "record.json")
	rawRec, err := os.ReadFile(recPath)
	if err != nil {
		t.Fatal(err)
	}
	var rec GenerationRecord
	if err := json.Unmarshal(rawRec, &rec); err != nil {
		t.Fatal(err)
	}
	rec.WorkspacePath = gwPath
	updatedRec, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(recPath, updatedRec, 0o600); err != nil {
		t.Fatal(err)
	}

	// DiscoverExisting finds .gw and flags LegacyStateDir.
	ws, err := DiscoverExisting(t.Context(), work, gw.wrapperEnv(false, nil))
	if err != nil {
		t.Fatalf("DiscoverExisting(.gw): %v", err)
	}
	if ws.Path != gwPath || !ws.LegacyStateDir {
		ws.Close()
		t.Fatalf("DiscoverExisting = (%s, legacy=%v), want (%s, true)", ws.Path, ws.LegacyStateDir, gwPath)
	}
	ws.Close()

	// OpenGatewaySession uses .gw without moving it and warns once.
	var notices bytes.Buffer
	sess, err := OpenGatewaySession(t.Context(), SessionOptions{
		Cwd:          work,
		Getenv:       gw.wrapperEnv(false, nil),
		Now:          gw.Now,
		Notices:      &notices,
		LegacyWarner: NewLegacyWarner(&notices),
	})
	if err != nil {
		t.Fatalf("OpenGatewaySession(.gw): %v", err)
	}
	if sess.Generation.Record.Name != res.Name {
		sess.Close()
		t.Fatalf("session name = %q, want %q", sess.Generation.Record.Name, res.Name)
	}
	sess.Close()
	if !strings.Contains(notices.String(), ".gw") || !strings.Contains(notices.String(), "bx migrate-workspace") {
		t.Fatalf("expected legacy .gw warning, got %q", notices.String())
	}
	if _, err := os.Lstat(bxPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("OpenGatewaySession must not auto-migrate .gw -> .bx, lstat(.bx) = %v", err)
	}

	// When both .bx and .gw exist in the same directory, .bx wins silently.
	gw.Advance(time.Second)
	work2 := t.TempDir()
	resBX, err := Init(t.Context(), InitOptions{Cwd: work2, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(work2, ".gw"), 0o700); err != nil {
		t.Fatal(err)
	}
	var notices2 bytes.Buffer
	sess2, err := OpenGatewaySession(t.Context(), SessionOptions{
		Cwd:          work2,
		Getenv:       gw.wrapperEnv(false, nil),
		Now:          gw.Now,
		Notices:      &notices2,
		LegacyWarner: NewLegacyWarner(&notices2),
	})
	if err != nil {
		t.Fatalf("OpenGatewaySession(.bx + .gw): %v", err)
	}
	if sess2.Generation.Record.Name != resBX.Name {
		sess2.Close()
		t.Fatalf("name = %q, want %q", sess2.Generation.Record.Name, resBX.Name)
	}
	sess2.Close()
	if notices2.Len() != 0 {
		t.Fatalf("expected no warning when .bx preferred over .gw, got %q", notices2.String())
	}

	// New enrollment when an empty .gw exists creates .bx and leaves .gw alone.
	gw.Advance(time.Second)
	work3 := t.TempDir()
	emptyGW := filepath.Join(work3, ".gw")
	if err := os.Mkdir(emptyGW, 0o700); err != nil {
		t.Fatal(err)
	}
	res3, err := Init(t.Context(), InitOptions{Cwd: work3, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now})
	if err != nil {
		t.Fatalf("Init with empty .gw: %v", err)
	}
	if res3.WorkspacePath != filepath.Join(work3, ".bx") {
		t.Fatalf("new enrollment path = %s, want %s", res3.WorkspacePath, filepath.Join(work3, ".bx"))
	}
	entries, err := os.ReadDir(emptyGW)
	if err != nil || len(entries) != 0 {
		t.Fatalf("empty .gw was modified: entries=%v err=%v", entries, err)
	}
}

func TestLegacySecretRefCompat(t *testing.T) {
	hex32 := "0123456789abcdef0123456789abcdef"

	// parseRunReferences accepts legacy gwref: for forward, raw, stored, cloudflare.
	env := []string{
		"FWD=gwref:token/api@https://api.example.com",
		"RAW=gwref:raw/deploy-key",
		"STORED=gwref:stored/" + hex32,
		"CF=gwref:cloudflare/dns@example.com",
	}
	forward, rawRefs, legacy, err := parseRunReferences(env)
	if err != nil {
		t.Fatalf("parseRunReferences(gwref): %v", err)
	}
	if !legacy {
		t.Fatal("parseRunReferences(gwref) did not report legacy=true")
	}
	if len(forward) != 2 || len(rawRefs) != 2 {
		t.Fatalf("parsed counts = (%d forward, %d raw), want (2, 2)", len(forward), len(rawRefs))
	}
	if !forward[0].legacy || !forward[1].legacy {
		t.Fatalf("expected forward specs to record legacy=true: %+v", forward)
	}

	// planForwardEnvironment sets BOTH _BX_URL/_BX_CA_FILE and _GW_URL/_GW_CA_FILE
	// for a legacy gwref: forward variable.
	outEnv, err := planForwardEnvironment("https://gw.example", &CloudflareCapability{
		Destination: "https://api.cloudflare.com",
		APIBaseURL:  "https://api.cloudflare.com/client/v4",
	}, "/etc/ca.pem", forward, env)
	if err != nil {
		t.Fatalf("planForwardEnvironment(gwref): %v", err)
	}
	envMap := make(map[string]string, len(outEnv))
	for _, entry := range outEnv {
		k, v, ok := strings.Cut(entry, "=")
		if ok {
			envMap[k] = v
		}
	}
	for _, k := range []string{"FWD_BX_URL", "FWD_GW_URL", "FWD_BX_CA_FILE", "FWD_GW_CA_FILE"} {
		if envMap[k] == "" {
			t.Fatalf("legacy gwref forward missing %s in env: %v", k, envMap)
		}
	}
	if envMap["FWD_BX_URL"] != envMap["FWD_GW_URL"] || !strings.HasPrefix(envMap["FWD_BX_URL"], "https://gw.example/fwd/") {
		t.Fatalf("unexpected forward URLs: %q / %q", envMap["FWD_BX_URL"], envMap["FWD_GW_URL"])
	}
	if envMap["FWD_BX_CA_FILE"] != "/etc/ca.pem" || envMap["FWD_GW_CA_FILE"] != "/etc/ca.pem" {
		t.Fatalf("unexpected forward CA files: %q / %q", envMap["FWD_BX_CA_FILE"], envMap["FWD_GW_CA_FILE"])
	}

	// Modern bxref: does NOT set _GW_URL/_GW_CA_FILE.
	modernEnv := []string{"FWD=bxref:token/api@https://api.example.com"}
	mFwd, _, mLegacy, err := parseRunReferences(modernEnv)
	if err != nil || mLegacy {
		t.Fatalf("modern bxref parse: err=%v legacy=%v", err, mLegacy)
	}
	mOut, err := planForwardEnvironment("https://gw.example", nil, "/etc/ca.pem", mFwd, modernEnv)
	if err != nil {
		t.Fatalf("planForwardEnvironment(bxref): %v", err)
	}
	mJoined := strings.Join(mOut, "\n")
	if !strings.Contains(mJoined, "FWD_BX_URL=https://gw.example/fwd/") || strings.Contains(mJoined, "FWD_GW_URL=") {
		t.Fatalf("modern bxref forward env unexpected: %v", mOut)
	}
}

func TestLegacySigningKeySentinelCompat(t *testing.T) {
	if isGW, legacy := classifyGatewaySigningKey("bx:bastion"); !isGW || legacy {
		t.Fatalf("classify(bx:bastion) = (%v, %v), want (true, false)", isGW, legacy)
	}
	if isGW, legacy := classifyGatewaySigningKey("gw:gateway"); !isGW || !legacy {
		t.Fatalf("classify(gw:gateway) = (%v, %v), want (true, true)", isGW, legacy)
	}
	// When Git uses `key::gw:gateway`, it writes `gw:gateway` into a temp file.
	tmpKey := filepath.Join(t.TempDir(), "signing-key")
	if err := os.WriteFile(tmpKey, []byte("gw:gateway\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if isGW, legacy := classifyGatewaySigningKey(tmpKey); !isGW || !legacy {
		t.Fatalf("classify(file containing gw:gateway) = (%v, %v), want (true, true)", isGW, legacy)
	}
	if isGW, legacy := classifyGatewaySigningKey("./gw:gateway"); isGW || legacy {
		t.Fatalf("classify(./gw:gateway) = (%v, %v), want (false, false)", isGW, legacy)
	}
	if ok, legacy := IsSigningKeySentinel("bx:bastion"); !ok || legacy {
		t.Fatalf("IsSigningKeySentinel(bx:bastion) = (%v, %v), want (true, false)", ok, legacy)
	}
	if ok, legacy := IsSigningKeySentinel("gw:gateway"); !ok || !legacy {
		t.Fatalf("IsSigningKeySentinel(gw:gateway) = (%v, %v), want (true, true)", ok, legacy)
	}
}

func TestMigrateWorkspace(t *testing.T) {
	gw := startTestGateway(t, time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC))

	makeLegacyGW := func(t *testing.T, work string) InitResult {
		t.Helper()
		gw.Advance(time.Second)
		res, err := Init(t.Context(), InitOptions{Cwd: work, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now})
		if err != nil {
			t.Fatal(err)
		}
		bxPath := filepath.Join(work, ".bx")
		gwPath := filepath.Join(work, ".gw")
		if err := os.Rename(bxPath, gwPath); err != nil {
			t.Fatal(err)
		}
		// Write a stale cfg/aws-config to confirm migration drops it.
		cfgDir := filepath.Join(gwPath, "gens", res.Generation, "cfg")
		if err := os.MkdirAll(cfgDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(cfgDir, "aws-config"), []byte("stale\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		recPath := filepath.Join(gwPath, "gens", res.Generation, "record.json")
		rawRec, err := os.ReadFile(recPath)
		if err != nil {
			t.Fatal(err)
		}
		var rec GenerationRecord
		if err := json.Unmarshal(rawRec, &rec); err != nil {
			t.Fatal(err)
		}
		rec.WorkspacePath = gwPath
		updatedRec, err := json.Marshal(rec)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(recPath, updatedRec, 0o600); err != nil {
			t.Fatal(err)
		}
		return res
	}

	t.Run("success_and_reuse_without_reenroll", func(t *testing.T) {
		work := t.TempDir()
		res := makeLegacyGW(t, work)

		migrated, err := MigrateWorkspace(t.Context(), work, gw.wrapperEnv(false, nil))
		if err != nil {
			t.Fatalf("MigrateWorkspace: %v", err)
		}
		wantFrom := filepath.Join(work, ".gw")
		wantTo := filepath.Join(work, ".bx")
		if migrated.FromPath != wantFrom || migrated.ToPath != wantTo || migrated.Generation != res.Generation {
			t.Fatalf("MigrateWorkspace = %+v, want from=%s to=%s gen=%s", migrated, wantFrom, wantTo, res.Generation)
		}
		if _, err := os.Lstat(wantFrom); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf(".gw still exists after migration: %v", err)
		}
		if _, err := os.Lstat(filepath.Join(wantTo, "gens", res.Generation, "cfg", "aws-config")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("stale cfg/aws-config still exists after migration: %v", err)
		}

		// Subsequent OpenGatewaySession loads .bx cleanly with zero warnings
		// and zero additional enrollment POSTs.
		var notices bytes.Buffer
		sess, err := OpenGatewaySession(t.Context(), SessionOptions{
			Cwd:          work,
			Getenv:       gw.wrapperEnv(false, nil),
			Now:          gw.Now,
			Notices:      &notices,
			LegacyWarner: NewLegacyWarner(&notices),
		})
		if err != nil {
			t.Fatalf("OpenGatewaySession after migration: %v", err)
		}
		defer sess.Close()
		if sess.Generation.Record.Name != res.Name || sess.Generation.Record.WorkspacePath != wantTo {
			t.Fatalf("migrated session record = %+v, want name=%s workspace=%s", sess.Generation.Record, res.Name, wantTo)
		}
		if notices.Len() != 0 {
			t.Fatalf("unexpected warning after migration: %q", notices.String())
		}
		if sess.Generation.ID != res.Generation {
			t.Fatalf("migrated generation = %s, want %s", sess.Generation.ID, res.Generation)
		}
	})

	t.Run("refuses_when_bx_already_exists", func(t *testing.T) {
		work := t.TempDir()
		_ = makeLegacyGW(t, work)
		bxPath := filepath.Join(work, ".bx")
		if err := os.Mkdir(bxPath, 0o700); err != nil {
			t.Fatal(err)
		}
		marker := filepath.Join(bxPath, "keep")
		if err := os.WriteFile(marker, []byte("untouched\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := MigrateWorkspace(t.Context(), work, gw.wrapperEnv(false, nil))
		if !errors.Is(err, ErrMigrationTargetExists) {
			t.Fatalf("MigrateWorkspace with existing .bx = %v, want ErrMigrationTargetExists", err)
		}
		if _, err := os.Lstat(filepath.Join(work, ".gw", "current")); err != nil {
			t.Fatalf(".gw was disturbed on refusal: %v", err)
		}
		if raw, err := os.ReadFile(marker); err != nil || string(raw) != "untouched\n" {
			t.Fatalf(".bx was disturbed on refusal: %q, %v", raw, err)
		}
	})

	t.Run("refuses_when_locked", func(t *testing.T) {
		work := t.TempDir()
		_ = makeLegacyGW(t, work)
		lockFile, err := os.OpenFile(filepath.Join(work, ".gw", "lock"), os.O_RDWR, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer lockFile.Close()
		if err := unix.Flock(int(lockFile.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = unix.Flock(int(lockFile.Fd()), unix.LOCK_UN) }()

		_, err = MigrateWorkspace(context.Background(), work, gw.wrapperEnv(false, nil))
		if !errors.Is(err, ErrWorkspaceBusy) {
			t.Fatalf("MigrateWorkspace while locked = %v, want ErrWorkspaceBusy", err)
		}
		if _, err := os.Lstat(filepath.Join(work, ".gw", "current")); err != nil {
			t.Fatalf(".gw was disturbed when busy: %v", err)
		}
		if _, err := os.Lstat(filepath.Join(work, ".bx")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf(".bx created while .gw was locked: %v", err)
		}
	})

	t.Run("refuses_when_no_gw_exists", func(t *testing.T) {
		work := t.TempDir()
		_, err := MigrateWorkspace(t.Context(), work, gw.wrapperEnv(false, nil))
		if !errors.Is(err, ErrWorkspaceNotFound) {
			t.Fatalf("MigrateWorkspace without .gw = %v, want ErrWorkspaceNotFound", err)
		}
	})
}

func TestMigrateWorkspaceFailureAndCrashSafety(t *testing.T) {
	gw := startTestGateway(t, time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC))

	makeLegacyGW := func(t *testing.T, work string) InitResult {
		t.Helper()
		gw.Advance(time.Second)
		res, err := Init(t.Context(), InitOptions{Cwd: work, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now})
		if err != nil {
			t.Fatal(err)
		}
		bxPath := filepath.Join(work, ".bx")
		gwPath := filepath.Join(work, ".gw")
		if err := os.Rename(bxPath, gwPath); err != nil {
			t.Fatal(err)
		}
		recPath := filepath.Join(gwPath, "gens", res.Generation, "record.json")
		rawRec, err := os.ReadFile(recPath)
		if err != nil {
			t.Fatal(err)
		}
		var rec GenerationRecord
		if err := json.Unmarshal(rawRec, &rec); err != nil {
			t.Fatal(err)
		}
		rec.WorkspacePath = gwPath
		updatedRec, err := json.Marshal(rec)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(recPath, updatedRec, 0o600); err != nil {
			t.Fatal(err)
		}
		return res
	}

	t.Run("parent_sync_EIO_leaves_usable_bx", func(t *testing.T) {
		work := t.TempDir()
		res := makeLegacyGW(t, work)

		origSync := fsyncParentDirFunc
		fsyncParentDirFunc = func(int) error { return syscall.EIO }
		t.Cleanup(func() { fsyncParentDirFunc = origSync })

		_, err := MigrateWorkspace(t.Context(), work, gw.wrapperEnv(false, nil))
		if !errors.Is(err, ErrDurabilityUncertain) {
			t.Fatalf("MigrateWorkspace with parent EIO = %v, want ErrDurabilityUncertain", err)
		}
		formatted := FormatClientError(err)
		if !strings.Contains(formatted, "durability uncertain") || !strings.Contains(formatted, filepath.Join(work, ".bx")) {
			t.Fatalf("FormatClientError(parent EIO) = %q, want durability uncertain naming .bx", formatted)
		}
		fsyncParentDirFunc = origSync

		// Identity MUST load cleanly at .bx despite the EIO during parent sync.
		sess, err := OpenGatewaySession(t.Context(), SessionOptions{
			Cwd:    work,
			Getenv: gw.wrapperEnv(false, nil),
			Now:    gw.Now,
		})
		if err != nil {
			t.Fatalf("OpenGatewaySession after parent EIO failed: %v", err)
		}
		defer sess.Close()
		if sess.Generation.Record.Name != res.Name || sess.Workspace.Path != filepath.Join(work, ".bx") {
			t.Fatalf("loaded = (%s, %s), want (%s, %s)", sess.Generation.Record.Name, sess.Workspace.Path, res.Name, filepath.Join(work, ".bx"))
		}

		// Second migrate-workspace must report already migrated.
		_, err = MigrateWorkspace(t.Context(), work, gw.wrapperEnv(false, nil))
		if !errors.Is(err, ErrAlreadyMigrated) || !strings.Contains(err.Error(), "already migrated") {
			t.Fatalf("second MigrateWorkspace = %v, want ErrAlreadyMigrated", err)
		}
	})

	for _, tc := range []struct {
		name string
		err  error
	}{
		{"record_write_ENOSPC_harmless", syscall.ENOSPC},
		{"record_write_EIO_harmless", syscall.EIO},
	} {
		t.Run(tc.name, func(t *testing.T) {
			work := t.TempDir()
			res := makeLegacyGW(t, work)
			bxPath := filepath.Join(work, ".bx")
			gwPath := filepath.Join(work, ".gw")

			origUpdate := migrateUpdateRecordHook
			migrateUpdateRecordHook = func(*Workspace, string, *mldsa.PrivateKey, GenerationRecord) (*LoadedGeneration, error) {
				return nil, tc.err
			}
			t.Cleanup(func() { migrateUpdateRecordHook = origUpdate })

			migrated, err := MigrateWorkspace(t.Context(), work, gw.wrapperEnv(false, nil))
			if err != nil {
				t.Fatalf("MigrateWorkspace should treat record rewrite %v as harmless, got: %v", tc.err, err)
			}
			if migrated.ToPath != bxPath {
				t.Fatalf("migrated.ToPath = %s, want %s", migrated.ToPath, bxPath)
			}
			migrateUpdateRecordHook = origUpdate

			// Confirm record.json still has the old .gw path on disk.
			recPath := filepath.Join(bxPath, "gens", res.Generation, "record.json")
			raw, err := os.ReadFile(recPath)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(raw), gwPath) {
				t.Fatalf("expected stale .gw path in record.json before lazy rewrite, got %s", raw)
			}

			// Identity must load cleanly at .bx.
			sess, err := OpenGatewaySession(t.Context(), SessionOptions{
				Cwd:    work,
				Getenv: gw.wrapperEnv(false, nil),
				Now:    gw.Now,
			})
			if err != nil {
				t.Fatalf("OpenGatewaySession after record rewrite failure: %v", err)
			}
			if sess.Generation.Record.Name != res.Name || sess.Workspace.Path != bxPath {
				sess.Close()
				t.Fatalf("loaded = (%s, %s), want (%s, %s)", sess.Generation.Record.Name, sess.Workspace.Path, res.Name, bxPath)
			}
			sess.Close()

			// Second migrate-workspace reports already migrated.
			_, err = MigrateWorkspace(t.Context(), work, gw.wrapperEnv(false, nil))
			if !errors.Is(err, ErrAlreadyMigrated) || !strings.Contains(err.Error(), "already migrated") {
				t.Fatalf("second MigrateWorkspace = %v, want ErrAlreadyMigrated", err)
			}

			// A later exclusive-lock write lazily rewrites record.json to .bx.
			if _, err := PrepareAWSExec(t.Context(), SessionOptions{Cwd: work, Getenv: gw.wrapperEnv(false, nil), Now: gw.Now}); err != nil {
				t.Fatalf("PrepareAWSExec lazy rewrite: %v", err)
			}
			rawAfter, err := os.ReadFile(recPath)
			if err != nil {
				t.Fatal(err)
			}
			var recAfter GenerationRecord
			if err := json.Unmarshal(rawAfter, &recAfter); err != nil {
				t.Fatal(err)
			}
			if recAfter.WorkspacePath != bxPath {
				t.Fatalf("lazy rewrite did not update workspace_path: got %q, want %q", recAfter.WorkspacePath, bxPath)
			}
		})
	}

	t.Run("ws_dir_sync_EIO_harmless", func(t *testing.T) {
		work := t.TempDir()
		res := makeLegacyGW(t, work)
		bxPath := filepath.Join(work, ".bx")

		origDirSync := fsyncDirFunc
		fsyncDirFunc = func(int) error { return syscall.EIO }
		t.Cleanup(func() { fsyncDirFunc = origDirSync })

		if _, err := MigrateWorkspace(t.Context(), work, gw.wrapperEnv(false, nil)); err != nil {
			t.Fatalf("MigrateWorkspace with post-rename dir sync EIO = %v, want nil", err)
		}
		fsyncDirFunc = origDirSync

		sess, err := OpenGatewaySession(t.Context(), SessionOptions{Cwd: work, Getenv: gw.wrapperEnv(false, nil), Now: gw.Now})
		if err != nil {
			t.Fatalf("OpenGatewaySession after dir sync EIO: %v", err)
		}
		defer sess.Close()
		if sess.Generation.Record.Name != res.Name || sess.Workspace.Path != bxPath {
			t.Fatalf("loaded = (%s, %s), want (%s, %s)", sess.Generation.Record.Name, sess.Workspace.Path, res.Name, bxPath)
		}
	})

	t.Run("process_killed_between_rename_and_record_rewrite", func(t *testing.T) {
		work := t.TempDir()
		res := makeLegacyGW(t, work)
		gwPath := filepath.Join(work, ".gw")
		bxPath := filepath.Join(work, ".bx")

		// Seed a stale aws-config pointing at .gw to confirm post-crash runs
		// regenerate it to .bx.
		cfgDir := filepath.Join(gwPath, "gens", res.Generation, "cfg")
		if err := os.MkdirAll(cfgDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(cfgDir, "aws-config"), []byte("[default]\ncredential_process = stale .gw\n"), 0o400); err != nil {
			t.Fatal(err)
		}

		exe, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.CommandContext(t.Context(), exe, "-test.run=^TestMigrateWorkspaceKillHelper$")
		cmd.Env = append(os.Environ(),
			"BX_TEST_KILL_MIGRATE_WORK="+work,
			"BX_CEILING_DIRECTORIES="+filepath.Dir(work),
		)
		out, err := cmd.CombinedOutput()
		if err == nil {
			t.Fatalf("expected child process to be killed by SIGKILL, but it exited 0: %s", out)
		}

		// .gw is gone, .bx exists with stale record.json naming .gw.
		if _, err := os.Lstat(gwPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf(".gw still present after killed migration: %v", err)
		}
		recPath := filepath.Join(bxPath, "gens", res.Generation, "record.json")
		rawRec, err := os.ReadFile(recPath)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(rawRec), gwPath) {
			t.Fatalf("expected record.json to still reference .gw after SIGKILL, got %s", rawRec)
		}

		// Identity loads cleanly at .bx.
		sess, err := OpenGatewaySession(t.Context(), SessionOptions{Cwd: work, Getenv: gw.wrapperEnv(false, nil), Now: gw.Now})
		if err != nil {
			t.Fatalf("OpenGatewaySession after SIGKILL migration failed: %v", err)
		}
		if sess.Generation.Record.Name != res.Name || sess.Workspace.Path != bxPath {
			sess.Close()
			t.Fatalf("loaded = (%s, %s), want (%s, %s)", sess.Generation.Record.Name, sess.Workspace.Path, res.Name, bxPath)
		}
		sess.Close()

		// PrepareAWSExec regenerates aws-config for .bx and lazily updates record.json.
		wiring, err := PrepareAWSExec(t.Context(), SessionOptions{Cwd: work, Getenv: gw.wrapperEnv(false, nil), Now: gw.Now})
		if err != nil {
			t.Fatalf("PrepareAWSExec after SIGKILL migration failed: %v", err)
		}
		cfgBytes, err := os.ReadFile(wiring.configPath)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(cfgBytes), bxPath) || strings.Contains(string(cfgBytes), gwPath) {
			t.Fatalf("aws-config not regenerated for .bx: %q", string(cfgBytes))
		}

		// Second migrate-workspace reports already migrated.
		_, err = MigrateWorkspace(t.Context(), work, gw.wrapperEnv(false, nil))
		if !errors.Is(err, ErrAlreadyMigrated) || !strings.Contains(err.Error(), "already migrated") {
			t.Fatalf("second MigrateWorkspace after SIGKILL = %v, want ErrAlreadyMigrated", err)
		}
	})

	t.Run("copied_dot_gw_next_to_original_still_rejected", func(t *testing.T) {
		work := t.TempDir()
		res := makeLegacyGW(t, work)
		gwPath := filepath.Join(work, ".gw")
		bxPath := filepath.Join(work, ".bx")

		// Copy .gw to .bx leaving original .gw in place with a different inode.
		if out, err := exec.Command("cp", "-a", gwPath, bxPath).CombinedOutput(); err != nil {
			t.Fatalf("cp -a: %v (%s)", err, out)
		}
		ws, err := openValidatedExistingWorkspace(bxPath)
		if err != nil {
			t.Fatal(err)
		}
		defer ws.Close()
		if _, err := ws.LoadCurrentGeneration(); !errors.Is(err, ErrWorkspaceRelocated) {
			t.Fatalf("LoadCurrentGeneration on copied .bx alongside .gw = %v, want ErrWorkspaceRelocated (gen %s)", err, res.Generation)
		}
	})
}

// TestMigrateWorkspaceKillHelper is invoked as a subprocess by
// TestMigrateWorkspaceFailureAndCrashSafety to SIGKILL itself immediately
// after renameNoReplaceAt(.gw -> .bx) before parent sync or record rewrite.
func TestMigrateWorkspaceKillHelper(t *testing.T) {
	work := os.Getenv("BX_TEST_KILL_MIGRATE_WORK")
	if work == "" {
		return
	}
	origHook := migrateAfterRenameHook
	migrateAfterRenameHook = func() {
		_ = syscall.Kill(os.Getpid(), syscall.SIGKILL)
	}
	defer func() { migrateAfterRenameHook = origHook }()

	_, _ = MigrateWorkspace(context.Background(), work, func(k string) string {
		if k == EnvCeilingDirs {
			return filepath.Dir(work)
		}
		return ""
	})
	t.Fatal("expected SIGKILL inside migrateAfterRenameHook")
}

func TestPrepareRunConcurrentMigration(t *testing.T) {
	gw := startTestGateway(t, time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC))

	makeLegacyGW := func(t *testing.T, work string) InitResult {
		t.Helper()
		gw.Advance(time.Second)
		res, err := Init(t.Context(), InitOptions{Cwd: work, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now})
		if err != nil {
			t.Fatal(err)
		}
		bxPath := filepath.Join(work, ".bx")
		gwPath := filepath.Join(work, ".gw")
		if err := os.Rename(bxPath, gwPath); err != nil {
			t.Fatal(err)
		}
		recPath := filepath.Join(gwPath, "gens", res.Generation, "record.json")
		rawRec, err := os.ReadFile(recPath)
		if err != nil {
			t.Fatal(err)
		}
		var rec GenerationRecord
		if err := json.Unmarshal(rawRec, &rec); err != nil {
			t.Fatal(err)
		}
		rec.WorkspacePath = gwPath
		updatedRec, err := json.Marshal(rec)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(recPath, updatedRec, 0o600); err != nil {
			t.Fatal(err)
		}
		return res
	}

	t.Run("PrepareRun_aws_paused_after_load", func(t *testing.T) {
		work := t.TempDir()
		_ = makeLegacyGW(t, work)
		bxPath := filepath.Join(work, ".bx")

		migratedOnce := false
		origHook := afterLoadCurrentForAWSPrepHook
		afterLoadCurrentForAWSPrepHook = func() {
			if migratedOnce {
				return
			}
			migratedOnce = true
			if _, merr := MigrateWorkspace(t.Context(), work, gw.wrapperEnv(false, nil)); merr != nil {
				t.Errorf("concurrent MigrateWorkspace failed: %v", merr)
			}
		}
		t.Cleanup(func() { afterLoadCurrentForAWSPrepHook = origHook })

		env, err := PrepareRun(
			t.Context(),
			SessionOptions{Cwd: work, Getenv: gw.wrapperEnv(false, nil), Now: gw.Now},
			"/usr/bin/aws",
			[]string{"aws", "--version"},
			[]string{"PATH=/usr/bin:/bin"},
		)
		if err != nil {
			t.Fatalf("PrepareRun during concurrent migration failed: %v", err)
		}
		if !migratedOnce {
			t.Fatal("test hook did not fire")
		}
		var cfgPath, homePath string
		for _, kv := range env {
			if v, ok := strings.CutPrefix(kv, "AWS_CONFIG_FILE="); ok {
				cfgPath = v
			}
			if v, ok := strings.CutPrefix(kv, "HOME="); ok {
				homePath = v
			}
		}
		if !strings.HasPrefix(cfgPath, bxPath+string(os.PathSeparator)) {
			t.Fatalf("AWS_CONFIG_FILE = %q, want under %s", cfgPath, bxPath)
		}
		if !strings.HasPrefix(homePath, bxPath+string(os.PathSeparator)) {
			t.Fatalf("HOME = %q, want under %s", homePath, bxPath)
		}
		rawCfg, err := os.ReadFile(cfgPath)
		if err != nil {
			t.Fatalf("AWS_CONFIG_FILE %q does not exist: %v", cfgPath, err)
		}
		if !strings.Contains(string(rawCfg), bxPath) {
			t.Fatalf("aws-config does not reference migrated .bx path: %q", string(rawCfg))
		}
	})

	t.Run("PrepareAWSExec_paused_after_load", func(t *testing.T) {
		work := t.TempDir()
		_ = makeLegacyGW(t, work)
		bxPath := filepath.Join(work, ".bx")

		migratedOnce := false
		origHook := afterLoadCurrentForAWSPrepHook
		afterLoadCurrentForAWSPrepHook = func() {
			if migratedOnce {
				return
			}
			migratedOnce = true
			if _, merr := MigrateWorkspace(t.Context(), work, gw.wrapperEnv(false, nil)); merr != nil {
				t.Errorf("concurrent MigrateWorkspace failed: %v", merr)
			}
		}
		t.Cleanup(func() { afterLoadCurrentForAWSPrepHook = origHook })

		wiring, err := PrepareAWSExec(t.Context(), SessionOptions{Cwd: work, Getenv: gw.wrapperEnv(false, nil), Now: gw.Now})
		if err != nil {
			t.Fatalf("PrepareAWSExec during concurrent migration failed: %v", err)
		}
		if !migratedOnce {
			t.Fatal("test hook did not fire")
		}
		if !strings.HasPrefix(wiring.configPath, bxPath+string(os.PathSeparator)) ||
			!strings.HasPrefix(wiring.home, bxPath+string(os.PathSeparator)) {
			t.Fatalf("wiring paths = (%q, %q), want under %s", wiring.configPath, wiring.home, bxPath)
		}
		rawCfg, err := os.ReadFile(wiring.configPath)
		if err != nil {
			t.Fatalf("configPath %q does not exist: %v", wiring.configPath, err)
		}
		if !strings.Contains(string(rawCfg), bxPath) {
			t.Fatalf("aws-config does not reference migrated .bx path: %q", string(rawCfg))
		}
	})

	t.Run("publishServiceCA_concurrent_migration", func(t *testing.T) {
		work := t.TempDir()
		_ = makeLegacyGW(t, work)
		bxPath := filepath.Join(work, ".bx")

		sess, err := OpenGatewaySession(t.Context(), SessionOptions{Cwd: work, Getenv: gw.wrapperEnv(false, nil), Now: gw.Now})
		if err != nil {
			t.Fatalf("OpenGatewaySession: %v", err)
		}
		defer sess.Close()
		if sess.Workspace.Path != filepath.Join(work, ".gw") {
			t.Fatalf("initial session workspace = %s, want .gw", sess.Workspace.Path)
		}

		// Migrate while the session is open, before publishServiceCA runs.
		if _, err := MigrateWorkspace(t.Context(), work, gw.wrapperEnv(false, nil)); err != nil {
			t.Fatalf("MigrateWorkspace: %v", err)
		}

		caPath, err := sess.publishServiceCA(t.Context(), []byte("-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n"))
		if err != nil {
			t.Fatalf("publishServiceCA after concurrent migration failed: %v", err)
		}
		if !strings.HasPrefix(caPath, bxPath+string(os.PathSeparator)) {
			t.Fatalf("caPath = %q, want under %s", caPath, bxPath)
		}
		if _, err := os.Stat(caPath); err != nil {
			t.Fatalf("published CA bundle %q does not exist: %v", caPath, err)
		}
	})
}

func TestExplicitSelectorRefusesAutoEnrollAfterMigration(t *testing.T) {
	gw := startTestGateway(t, time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC))

	for _, envName := range []string{"GW_DIR", "BX_DIR"} {
		t.Run(envName, func(t *testing.T) {
			work := t.TempDir()
			gw.Advance(time.Second)
			gwPath := filepath.Join(work, ".gw")
			bxPath := filepath.Join(work, ".bx")

			// Enroll initially into <work>/.gw using explicit selector.
			baseEnv := func(withToken bool) GetenvFunc {
				extra := map[string]string{envName: gwPath}
				var warn bytes.Buffer
				raw := gw.wrapperEnv(withToken, extra)
				return WrapLegacyEnv(raw, func(k string) (string, bool) {
					v := raw(k)
					return v, v != ""
				}, NewLegacyWarner(&warn))
			}

			res, err := Init(t.Context(), InitOptions{Cwd: work, Getenv: baseEnv(true), Now: gw.Now})
			if err != nil {
				t.Fatalf("initial Init(%s=%s): %v", envName, gwPath, err)
			}
			enrollsBefore := gw.enrollHits.Load()

			// Migrate using the explicit selector.
			migrated, err := MigrateWorkspace(t.Context(), work, baseEnv(false))
			if err != nil {
				t.Fatalf("MigrateWorkspace: %v", err)
			}
			if !migrated.ExplicitSelector || migrated.FromPath != gwPath || migrated.ToPath != bxPath {
				t.Fatalf("MigrateWorkspace = %+v, want ExplicitSelector=true %s -> %s", migrated, gwPath, bxPath)
			}

			// With stale explicit selector and bootstrap token set, NO command
			// may auto-enroll a second identity at .gw; all must refuse with
			// ErrWorkspaceMigrated and the exact selector update hint.
			checkRefused := func(label string, err error) {
				t.Helper()
				if !errors.Is(err, ErrWorkspaceMigrated) {
					t.Fatalf("%s: err = %v, want ErrWorkspaceMigrated", label, err)
				}
				msg := FormatClientError(err)
				wantHint := "set BX_DIR=" + bxPath + " and unset GW_DIR, or unset both to use discovery"
				if !strings.Contains(msg, wantHint) {
					t.Fatalf("%s: formatted error %q missing %q", label, msg, wantHint)
				}
			}

			_, err = DiscoverExisting(t.Context(), work, baseEnv(true))
			checkRefused("DiscoverExisting", err)

			_, err = OpenGatewaySession(t.Context(), SessionOptions{Cwd: work, Getenv: baseEnv(true), Now: gw.Now})
			checkRefused("OpenGatewaySession", err)

			_, err = Init(t.Context(), InitOptions{Cwd: work, Getenv: baseEnv(true), Now: gw.Now})
			checkRefused("Init", err)

			_, err = PrepareAWSExec(t.Context(), SessionOptions{Cwd: work, Getenv: baseEnv(true), Now: gw.Now})
			checkRefused("PrepareAWSExec", err)

			_, err = PrepareRun(t.Context(), SessionOptions{Cwd: work, Getenv: baseEnv(true), Now: gw.Now},
				"/usr/bin/aws", []string{"aws", "--version"}, []string{"PATH=/usr/bin:/bin"})
			checkRefused("PrepareRun", err)

			// Second MigrateWorkspace with stale selector reports already migrated + hint.
			_, err = MigrateWorkspace(t.Context(), work, baseEnv(false))
			if !errors.Is(err, ErrAlreadyMigrated) || !strings.Contains(FormatClientError(err), "BX_DIR="+bxPath) {
				t.Fatalf("second MigrateWorkspace with stale %s = %v", envName, err)
			}

			if got := gw.enrollHits.Load(); got != enrollsBefore {
				t.Fatalf("stale explicit selector triggered %d extra enrollment POST(s)", got-enrollsBefore)
			}
			if _, err := os.Lstat(gwPath); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("stale explicit selector recreated .gw: %v", err)
			}

			// Updating selector to BX_DIR=<bxPath> (without GW_DIR) reuses the original identity.
			updatedEnv := gw.wrapperEnv(true, map[string]string{"BX_DIR": bxPath})
			sess, err := OpenGatewaySession(t.Context(), SessionOptions{Cwd: work, Getenv: updatedEnv, Now: gw.Now})
			if err != nil {
				t.Fatalf("OpenGatewaySession with updated BX_DIR: %v", err)
			}
			defer sess.Close()
			if sess.Generation.Record.Name != res.Name {
				t.Fatalf("reused name = %q, want %q", sess.Generation.Record.Name, res.Name)
			}
		})
	}
}

func TestDiscoveryConcurrentMigrationKeepsNestedIdentity(t *testing.T) {
	gw := startTestGateway(t, time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC))

	makeLegacyAt := func(t *testing.T, dir string) InitResult {
		t.Helper()
		gw.Advance(time.Second)
		res, err := Init(t.Context(), InitOptions{
			Cwd:    dir,
			Getenv: gw.wrapperEnv(true, map[string]string{EnvCeilingDirs: filepath.Dir(dir)}),
			Now:    gw.Now,
		})
		if err != nil {
			t.Fatalf("Init(%s): %v", dir, err)
		}
		bxPath := filepath.Join(dir, ".bx")
		gwPath := filepath.Join(dir, ".gw")
		if err := os.Rename(bxPath, gwPath); err != nil {
			t.Fatal(err)
		}
		recPath := filepath.Join(gwPath, "gens", res.Generation, "record.json")
		rawRec, err := os.ReadFile(recPath)
		if err != nil {
			t.Fatal(err)
		}
		var rec GenerationRecord
		if err := json.Unmarshal(rawRec, &rec); err != nil {
			t.Fatal(err)
		}
		rec.WorkspacePath = gwPath
		updatedRec, err := json.Marshal(rec)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(recPath, updatedRec, 0o600); err != nil {
			t.Fatal(err)
		}
		return res
	}

	t.Run("migration_between_bx_miss_and_gw_check", func(t *testing.T) {
		root := t.TempDir()
		parentDir := filepath.Join(root, "parent")
		nestedDir := filepath.Join(parentDir, "nested")
		if err := os.MkdirAll(nestedDir, 0o700); err != nil {
			t.Fatal(err)
		}
		// Enroll distinct identities in parent (.bx) and nested (.gw).
		gw.Advance(time.Second)
		parentRes, err := Init(t.Context(), InitOptions{
			Cwd:    parentDir,
			Getenv: gw.wrapperEnv(true, map[string]string{EnvCeilingDirs: root}),
			Now:    gw.Now,
		})
		if err != nil {
			t.Fatalf("parent Init: %v", err)
		}
		nestedRes := makeLegacyAt(t, nestedDir)
		if nestedRes.Generation == parentRes.Generation {
			t.Fatal("expected distinct generations for parent and nested workspaces")
		}

		var migrated atomic.Bool
		origHook := afterDiscoverBXMissHook
		afterDiscoverBXMissHook = func(dir string) {
			if dir != nestedDir || !migrated.CompareAndSwap(false, true) {
				return
			}
			if _, merr := MigrateWorkspace(t.Context(), nestedDir, gw.wrapperEnv(false, map[string]string{EnvCeilingDirs: parentDir})); merr != nil {
				t.Errorf("concurrent MigrateWorkspace(nested): %v", merr)
			}
		}
		t.Cleanup(func() { afterDiscoverBXMissHook = origHook })

		sess, err := OpenGatewaySession(t.Context(), SessionOptions{
			Cwd:    nestedDir,
			Getenv: gw.wrapperEnv(false, map[string]string{EnvCeilingDirs: root}),
			Now:    gw.Now,
		})
		if err != nil {
			t.Fatalf("OpenGatewaySession(nested): %v", err)
		}
		defer sess.Close()
		if !migrated.Load() {
			t.Fatal("afterDiscoverBXMissHook did not trigger")
		}
		wantPath := filepath.Join(nestedDir, ".bx")
		if sess.Workspace.Path != wantPath || sess.Workspace.Inherited || sess.Generation.ID != nestedRes.Generation || sess.Generation.Record.Name != nestedRes.Name {
			t.Fatalf("selected workspace = (path=%s inherited=%v gen=%s name=%s), want nested (path=%s inherited=false gen=%s name=%s)",
				sess.Workspace.Path, sess.Workspace.Inherited, sess.Generation.ID, sess.Generation.Record.Name,
				wantPath, nestedRes.Generation, nestedRes.Name)
		}
	})

	t.Run("migration_after_gw_found_before_open", func(t *testing.T) {
		root := t.TempDir()
		parentDir := filepath.Join(root, "parent")
		nestedDir := filepath.Join(parentDir, "nested")
		if err := os.MkdirAll(nestedDir, 0o700); err != nil {
			t.Fatal(err)
		}
		gw.Advance(time.Second)
		if _, err := Init(t.Context(), InitOptions{
			Cwd:    parentDir,
			Getenv: gw.wrapperEnv(true, map[string]string{EnvCeilingDirs: root}),
			Now:    gw.Now,
		}); err != nil {
			t.Fatalf("parent Init: %v", err)
		}
		nestedRes := makeLegacyAt(t, nestedDir)
		nestedGW := filepath.Join(nestedDir, ".gw")
		nestedBX := filepath.Join(nestedDir, ".bx")

		var migrated atomic.Bool
		origHook := afterDiscoverCandidateHook
		afterDiscoverCandidateHook = func(cand string) {
			if cand != nestedGW || !migrated.CompareAndSwap(false, true) {
				return
			}
			if _, merr := MigrateWorkspace(t.Context(), nestedDir, gw.wrapperEnv(false, map[string]string{EnvCeilingDirs: parentDir})); merr != nil {
				t.Errorf("concurrent MigrateWorkspace(nested): %v", merr)
			}
		}
		t.Cleanup(func() { afterDiscoverCandidateHook = origHook })

		sess, err := OpenGatewaySession(t.Context(), SessionOptions{
			Cwd:    nestedDir,
			Getenv: gw.wrapperEnv(false, map[string]string{EnvCeilingDirs: root}),
			Now:    gw.Now,
		})
		if err != nil {
			t.Fatalf("OpenGatewaySession(nested) after .gw->.bx before open: %v", err)
		}
		defer sess.Close()
		if !migrated.Load() {
			t.Fatal("afterDiscoverCandidateHook did not trigger")
		}
		if sess.Workspace.Path != nestedBX || sess.Workspace.Inherited || sess.Generation.ID != nestedRes.Generation {
			t.Fatalf("selected workspace = (path=%s inherited=%v gen=%s), want nested (path=%s inherited=false gen=%s)",
				sess.Workspace.Path, sess.Workspace.Inherited, sess.Generation.ID, nestedBX, nestedRes.Generation)
		}
	})

	t.Run("cancelled_context_stops_retry", func(t *testing.T) {
		root := t.TempDir()
		nestedDir := filepath.Join(root, "nested")
		if err := os.MkdirAll(nestedDir, 0o700); err != nil {
			t.Fatal(err)
		}
		_ = makeLegacyAt(t, nestedDir)
		nestedGW := filepath.Join(nestedDir, ".gw")

		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()

		origHook := afterDiscoverCandidateHook
		afterDiscoverCandidateHook = func(cand string) {
			if cand == nestedGW {
				if _, merr := MigrateWorkspace(t.Context(), nestedDir, gw.wrapperEnv(false, map[string]string{EnvCeilingDirs: root})); merr != nil {
					t.Errorf("concurrent MigrateWorkspace: %v", merr)
				}
				cancel()
			}
		}
		t.Cleanup(func() { afterDiscoverCandidateHook = origHook })

		_, err := DiscoverExisting(ctx, nestedDir, gw.wrapperEnv(false, map[string]string{EnvCeilingDirs: root}))
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("DiscoverExisting with cancelled ctx = %v, want context.Canceled", err)
		}
	})
}

func TestPrepareRunMigrationDuringCapabilitiesAndBearers(t *testing.T) {
	gw := startTestGateway(t, time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC))

	makeLegacyGW := func(t *testing.T, work string) InitResult {
		t.Helper()
		gw.Advance(time.Second)
		res, err := Init(t.Context(), InitOptions{Cwd: work, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now})
		if err != nil {
			t.Fatal(err)
		}
		bxPath := filepath.Join(work, ".bx")
		gwPath := filepath.Join(work, ".gw")
		if err := os.Rename(bxPath, gwPath); err != nil {
			t.Fatal(err)
		}
		recPath := filepath.Join(gwPath, "gens", res.Generation, "record.json")
		rawRec, err := os.ReadFile(recPath)
		if err != nil {
			t.Fatal(err)
		}
		var rec GenerationRecord
		if err := json.Unmarshal(rawRec, &rec); err != nil {
			t.Fatal(err)
		}
		rec.WorkspacePath = gwPath
		updatedRec, err := json.Marshal(rec)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(recPath, updatedRec, 0o600); err != nil {
			t.Fatal(err)
		}
		return res
	}

	t.Run("migration_during_capabilities_aws_no_bearer", func(t *testing.T) {
		work := t.TempDir()
		res := makeLegacyGW(t, work)
		gwPath := filepath.Join(work, ".gw")
		bxPath := filepath.Join(work, ".bx")

		origHandler := gw.server.Handler
		t.Cleanup(func() { gw.server.Handler = origHandler })

		var capsCalls atomic.Int32
		var migrated atomic.Bool
		gw.server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != RouteCapabilities {
				origHandler.ServeHTTP(w, r)
				return
			}
			capsCalls.Add(1)
			rec := httptest.NewRecorder()
			origHandler.ServeHTTP(rec, r)
			var caps CapabilitiesResponse
			if err := json.Unmarshal(rec.Body.Bytes(), &caps); err != nil {
				t.Errorf("unmarshal capabilities: %v", err)
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			caps.Standing = append(caps.Standing, RuleSummary{
				Permission: "aws:assume",
				Target:     "qa",
			})
			// Confirm the initial .gw aws-config exists before migrating mid-request.
			if migrated.CompareAndSwap(false, true) {
				oldCfg := filepath.Join(gwPath, "gens", res.Generation, "cfg", "aws-config")
				if _, err := os.Stat(oldCfg); err != nil {
					t.Errorf("expected initial aws-config at %s before migration: %v", oldCfg, err)
				}
				if _, err := MigrateWorkspace(t.Context(), work, gw.wrapperEnv(false, nil)); err != nil {
					t.Errorf("MigrateWorkspace during capabilities: %v", err)
				}
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(rec.Code)
			_ = json.NewEncoder(w).Encode(caps)
		})

		env, err := PrepareRun(
			t.Context(),
			SessionOptions{
				Cwd:    work,
				Getenv: gw.wrapperEnv(false, map[string]string{EnvAWSTarget: "qa"}),
				Now:    gw.Now,
			},
			"/usr/bin/aws",
			[]string{"aws", "sts", "get-caller-identity"},
			[]string{"PATH=/usr/bin:/bin"},
		)
		if err != nil {
			t.Fatalf("PrepareRun during capabilities migration failed: %v", err)
		}
		if !migrated.Load() {
			t.Fatal("capabilities handler did not trigger migration")
		}
		if got := capsCalls.Load(); got != 1 {
			t.Fatalf("capabilities calls = %d, want 1", got)
		}
		var cfgPath, homePath string
		for _, kv := range env {
			if v, ok := strings.CutPrefix(kv, "AWS_CONFIG_FILE="); ok {
				cfgPath = v
			}
			if v, ok := strings.CutPrefix(kv, "HOME="); ok {
				homePath = v
			}
		}
		if !strings.HasPrefix(cfgPath, bxPath+string(os.PathSeparator)) {
			t.Fatalf("AWS_CONFIG_FILE = %q, want under %s", cfgPath, bxPath)
		}
		if !strings.HasPrefix(homePath, bxPath+string(os.PathSeparator)) {
			t.Fatalf("HOME = %q, want under %s", homePath, bxPath)
		}
		rawCfg, err := os.ReadFile(cfgPath)
		if err != nil {
			t.Fatalf("AWS_CONFIG_FILE %q does not exist: %v", cfgPath, err)
		}
		if !strings.Contains(string(rawCfg), bxPath) || strings.Contains(string(rawCfg), gwPath) {
			t.Fatalf("aws-config does not reference migrated .bx path: %q", string(rawCfg))
		}
		if _, err := os.Stat(homePath); err != nil {
			t.Fatalf("HOME %q does not exist: %v", homePath, err)
		}
	})

	t.Run("migration_during_bearer_acquisition_refreshes_paths_without_repeating_redemption", func(t *testing.T) {
		work := t.TempDir()
		_ = makeLegacyGW(t, work)
		bxPath := filepath.Join(work, ".bx")

		caFile := gw.pinFile

		origHandler := gw.server.Handler
		t.Cleanup(func() { gw.server.Handler = origHandler })

		var bearerCalls atomic.Int32
		var migrated atomic.Bool
		gw.server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case RouteCapabilities:
				rec := httptest.NewRecorder()
				origHandler.ServeHTTP(rec, r)
				var caps CapabilitiesResponse
				if err := json.Unmarshal(rec.Body.Bytes(), &caps); err != nil {
					t.Errorf("unmarshal capabilities: %v", err)
					w.WriteHeader(http.StatusInternalServerError)
					return
				}
				exp := gw.Now().Add(time.Hour)
				caps.HetznerProjects = []HetznerProjectCapability{{Name: "prod"}}
				caps.LiveGrants = []RequestPairResult{{
					Permission: "hcloud:read",
					Target:     "prod",
					ExpiresAt:  &exp,
				}}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(rec.Code)
				_ = json.NewEncoder(w).Encode(caps)
				return
			case fixedBearerRoute:
				bearerCalls.Add(1)
				if migrated.CompareAndSwap(false, true) {
					if _, err := MigrateWorkspace(t.Context(), work, gw.wrapperEnv(false, nil)); err != nil {
						t.Errorf("MigrateWorkspace during bearer acquisition: %v", err)
					}
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"id":         strings.Repeat("a", 64),
					"token":      bearer.HetznerPrefix + strings.Repeat("b", bearer.HetznerLength-len(bearer.HetznerPrefix)),
					"expires_at": gw.Now().Add(time.Hour).Format(time.RFC3339Nano),
				})
				return
			default:
				origHandler.ServeHTTP(w, r)
			}
		})

		env, err := PrepareRun(
			t.Context(),
			SessionOptions{
				Cwd: work,
				Getenv: gw.wrapperEnv(false, map[string]string{
					EnvHCloudProject: "prod",
					EnvServiceCAFile: caFile,
				}),
				Now: gw.Now,
			},
			"/usr/bin/aws",
			[]string{"aws", "sts", "get-caller-identity"},
			[]string{"PATH=/usr/bin:/bin"},
		)
		if err != nil {
			t.Fatalf("PrepareRun during bearer migration failed: %v", err)
		}
		if !migrated.Load() {
			t.Fatal("bearer handler did not trigger migration")
		}
		if got := bearerCalls.Load(); got != 1 {
			t.Fatalf("bearer redemption calls = %d, want 1", got)
		}
		var cfgPath, homePath, sslCertFile string
		for _, kv := range env {
			if v, ok := strings.CutPrefix(kv, "AWS_CONFIG_FILE="); ok {
				cfgPath = v
			}
			if v, ok := strings.CutPrefix(kv, "HOME="); ok {
				homePath = v
			}
			if v, ok := strings.CutPrefix(kv, "SSL_CERT_FILE="); ok {
				sslCertFile = v
			}
		}
		for label, p := range map[string]string{
			"AWS_CONFIG_FILE": cfgPath,
			"HOME":            homePath,
			"SSL_CERT_FILE":   sslCertFile,
		} {
			if !strings.HasPrefix(p, bxPath+string(os.PathSeparator)) {
				t.Fatalf("%s = %q, want under %s", label, p, bxPath)
			}
			if _, err := os.Stat(p); err != nil {
				t.Fatalf("%s path %q does not exist: %v", label, p, err)
			}
		}
	})
}

func TestExplicitSelectorGuardsEmptyLegacyAndSiblingErrors(t *testing.T) {
	gw := startTestGateway(t, time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC))

	makeSelectorEnv := func(envName, path string, withToken bool) GetenvFunc {
		extra := map[string]string{envName: path}
		var warn bytes.Buffer
		raw := gw.wrapperEnv(withToken, extra)
		return WrapLegacyEnv(raw, func(k string) (string, bool) {
			v := raw(k)
			return v, v != ""
		}, NewLegacyWarner(&warn))
	}

	t.Run("empty_legacy_gw_with_healthy_sibling_bx", func(t *testing.T) {
		for _, envName := range []string{"GW_DIR", "BX_DIR"} {
			t.Run(envName, func(t *testing.T) {
				work := t.TempDir()
				gw.Advance(time.Second)
				gwPath := filepath.Join(work, ".gw")
				bxPath := filepath.Join(work, ".bx")

				if _, err := Init(t.Context(), InitOptions{Cwd: work, Getenv: makeSelectorEnv(envName, gwPath, true), Now: gw.Now}); err != nil {
					t.Fatalf("initial Init: %v", err)
				}
				if _, err := MigrateWorkspace(t.Context(), work, makeSelectorEnv(envName, gwPath, false)); err != nil {
					t.Fatalf("MigrateWorkspace: %v", err)
				}
				// Recreate empty 0700 .gw directory as a launcher might.
				if err := os.Mkdir(gwPath, 0o700); err != nil {
					t.Fatal(err)
				}
				enrollsBefore := gw.enrollHits.Load()
				wantHint := "set BX_DIR=" + bxPath + " and unset GW_DIR, or unset both to use discovery"
				checkRefused := func(label string, err error) {
					t.Helper()
					if !errors.Is(err, ErrWorkspaceMigrated) {
						t.Fatalf("%s: err = %v, want ErrWorkspaceMigrated", label, err)
					}
					if msg := FormatClientError(err); !strings.Contains(msg, wantHint) {
						t.Fatalf("%s: formatted %q missing %q", label, msg, wantHint)
					}
				}

				_, err := DiscoverExisting(t.Context(), work, makeSelectorEnv(envName, gwPath, true))
				checkRefused("DiscoverExisting", err)

				_, err = OpenGatewaySession(t.Context(), SessionOptions{Cwd: work, Getenv: makeSelectorEnv(envName, gwPath, true), Now: gw.Now})
				checkRefused("OpenGatewaySession", err)

				_, err = Init(t.Context(), InitOptions{Cwd: work, Getenv: makeSelectorEnv(envName, gwPath, true), Now: gw.Now})
				checkRefused("Init", err)

				_, err = PrepareAWSExec(t.Context(), SessionOptions{Cwd: work, Getenv: makeSelectorEnv(envName, gwPath, true), Now: gw.Now})
				checkRefused("PrepareAWSExec", err)

				_, err = PrepareRun(t.Context(), SessionOptions{Cwd: work, Getenv: makeSelectorEnv(envName, gwPath, true), Now: gw.Now},
					"/usr/bin/aws", []string{"aws", "--version"}, []string{"PATH=/usr/bin:/bin"})
				checkRefused("PrepareRun", err)

				if got := gw.enrollHits.Load(); got != enrollsBefore {
					t.Fatalf("empty .gw with healthy .bx triggered %d enrollment POST(s)", got-enrollsBefore)
				}
			})
		}
	})

	t.Run("sibling_current_read_EIO_propagates_no_post", func(t *testing.T) {
		work := t.TempDir()
		gw.Advance(time.Second)
		gwPath := filepath.Join(work, ".gw")
		if _, err := Init(t.Context(), InitOptions{Cwd: work, Getenv: makeSelectorEnv("GW_DIR", gwPath, true), Now: gw.Now}); err != nil {
			t.Fatal(err)
		}
		if _, err := MigrateWorkspace(t.Context(), work, makeSelectorEnv("GW_DIR", gwPath, false)); err != nil {
			t.Fatal(err)
		}

		enrollsBefore := gw.enrollHits.Load()
		origRead := readCurrentFileFunc
		readCurrentFileFunc = func(*os.File) ([]byte, error) { return nil, syscall.EIO }
		t.Cleanup(func() { readCurrentFileFunc = origRead })

		for _, tc := range []struct {
			name string
			fn   func() error
		}{
			{"DiscoverExisting", func() error {
				_, err := DiscoverExisting(t.Context(), work, makeSelectorEnv("GW_DIR", gwPath, true))
				return err
			}},
			{"OpenGatewaySession", func() error {
				_, err := OpenGatewaySession(t.Context(), SessionOptions{Cwd: work, Getenv: makeSelectorEnv("GW_DIR", gwPath, true), Now: gw.Now})
				return err
			}},
			{"Init", func() error {
				_, err := Init(t.Context(), InitOptions{Cwd: work, Getenv: makeSelectorEnv("GW_DIR", gwPath, true), Now: gw.Now})
				return err
			}},
		} {
			err := tc.fn()
			if !errors.Is(err, syscall.EIO) {
				t.Fatalf("%s with sibling EIO = %v, want syscall.EIO", tc.name, err)
			}
		}
		if got := gw.enrollHits.Load(); got != enrollsBefore {
			t.Fatalf("sibling EIO triggered %d enrollment POST(s)", got-enrollsBefore)
		}
	})

	t.Run("sibling_bx_unreadable_bad_mode_or_truncated_current_no_post", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			mutate func(t *testing.T, bxPath string)
		}{
			{
				name: "unreadable_bx_dir",
				mutate: func(t *testing.T, bxPath string) {
					if err := os.Chmod(bxPath, 0o000); err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() { _ = os.Chmod(bxPath, 0o700) })
				},
			},
			{
				name: "bad_mode_current",
				mutate: func(t *testing.T, bxPath string) {
					cur := filepath.Join(bxPath, "current")
					if err := os.Chmod(cur, 0o644); err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() { _ = os.Chmod(cur, 0o600) })
				},
			},
			{
				name: "truncated_current",
				mutate: func(t *testing.T, bxPath string) {
					cur := filepath.Join(bxPath, "current")
					if err := os.WriteFile(cur, nil, 0o600); err != nil {
						t.Fatal(err)
					}
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				work := t.TempDir()
				gw.Advance(time.Second)
				gwPath := filepath.Join(work, ".gw")
				bxPath := filepath.Join(work, ".bx")
				if _, err := Init(t.Context(), InitOptions{Cwd: work, Getenv: makeSelectorEnv("GW_DIR", gwPath, true), Now: gw.Now}); err != nil {
					t.Fatal(err)
				}
				if _, err := MigrateWorkspace(t.Context(), work, makeSelectorEnv("GW_DIR", gwPath, false)); err != nil {
					t.Fatal(err)
				}
				tc.mutate(t, bxPath)
				enrollsBefore := gw.enrollHits.Load()

				if _, err := OpenGatewaySession(t.Context(), SessionOptions{Cwd: work, Getenv: makeSelectorEnv("GW_DIR", gwPath, true), Now: gw.Now}); err == nil {
					t.Fatalf("OpenGatewaySession unexpectedly succeeded for %s", tc.name)
				}
				if _, err := Init(t.Context(), InitOptions{Cwd: work, Getenv: makeSelectorEnv("GW_DIR", gwPath, true), Now: gw.Now}); err == nil {
					t.Fatalf("Init unexpectedly succeeded for %s", tc.name)
				}
				if got := gw.enrollHits.Load(); got != enrollsBefore {
					t.Fatalf("%s triggered %d enrollment POST(s)", tc.name, got-enrollsBefore)
				}
				if _, err := os.Lstat(gwPath); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("%s recreated .gw: %v", tc.name, err)
				}
			})
		}
	})

	t.Run("explicit_enrolled_legacy_gw_keeps_working_beside_bx", func(t *testing.T) {
		work := t.TempDir()
		gwPath := filepath.Join(work, ".gw")
		bxPath := filepath.Join(work, ".bx")

		gw.Advance(time.Second)
		gwRes, err := Init(t.Context(), InitOptions{Cwd: work, Getenv: makeSelectorEnv("GW_DIR", gwPath, true), Now: gw.Now})
		if err != nil {
			t.Fatalf("Init .gw: %v", err)
		}
		gw.Advance(time.Second)
		bxRes, err := Init(t.Context(), InitOptions{Cwd: work, Getenv: makeSelectorEnv("BX_DIR", bxPath, true), Now: gw.Now})
		if err != nil {
			t.Fatalf("Init .bx: %v", err)
		}
		if gwRes.Generation == bxRes.Generation {
			t.Fatal("expected distinct generations")
		}

		for _, envName := range []string{"GW_DIR", "BX_DIR"} {
			sess, err := OpenGatewaySession(t.Context(), SessionOptions{Cwd: work, Getenv: makeSelectorEnv(envName, gwPath, false), Now: gw.Now})
			if err != nil {
				t.Fatalf("OpenGatewaySession(%s=%s): %v", envName, gwPath, err)
			}
			if sess.Workspace.Path != gwPath || sess.Generation.ID != gwRes.Generation {
				sess.Close()
				t.Fatalf("loaded (%s, %s), want (%s, %s)", sess.Workspace.Path, sess.Generation.ID, gwPath, gwRes.Generation)
			}
			sess.Close()
		}
	})
}

func TestStaleRecordTempCleanedOnNextRecordWrite(t *testing.T) {
	gw := startTestGateway(t, time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC))
	work := t.TempDir()
	res, err := Init(t.Context(), InitOptions{Cwd: work, Getenv: gw.wrapperEnv(true, nil), Now: gw.Now})
	if err != nil {
		t.Fatal(err)
	}
	genDir := filepath.Join(work, ".bx", "gens", res.Generation)
	staleTmp := filepath.Join(genDir, ".tmp.record.json.0123456789abcdef")
	unrelated := filepath.Join(genDir, "keep-me")
	if err := os.WriteFile(staleTmp, []byte("partial"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(unrelated, []byte("user"), 0o600); err != nil {
		t.Fatal(err)
	}

	ws, err := openValidatedExistingWorkspace(filepath.Join(work, ".bx"))
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()
	lock, err := ws.LockExclusive()
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Unlock()
	loaded, err := ws.loadGenerationFilesLocked(res.Generation)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ws.updateGenerationRecordLocked(res.Generation, loaded.PrivateKey, loaded.Record); err != nil {
		t.Fatalf("updateGenerationRecordLocked: %v", err)
	}
	if _, err := os.Lstat(staleTmp); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stale %s was not cleaned up: %v", staleTmp, err)
	}
	if raw, err := os.ReadFile(unrelated); err != nil || string(raw) != "user" {
		t.Fatalf("unrelated file was disturbed: %q, %v", raw, err)
	}
}
