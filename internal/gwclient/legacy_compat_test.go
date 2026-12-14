package gwclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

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
