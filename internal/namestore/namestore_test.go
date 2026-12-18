package namestore

import (
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/agentname"
	"github.com/rot256/agent-oidc-gateway/internal/agentpki"
)

// WithMaxGlobalSlugs overrides the namespace slug cap (for fast tests).
func WithMaxGlobalSlugs(maxGlobalSlugs int) Option {
	return func(s *Store) { s.maxGlobalSlugs = maxGlobalSlugs }
}

// pickMu serializes reserveSlug so concurrent callers cannot swap each
// other's picker between setting it and reserving.
var pickMu sync.Mutex

// reserveSlug reserves with a picker that always proposes slug, so the
// result is slug when it was never allocated and the next slug-<n>
// otherwise.
func reserveSlug(s *Store, p ReserveParams, slug string, now func() time.Time) (Reservation, error) {
	pickMu.Lock()
	defer pickMu.Unlock()
	s.pickName = func() (string, error) { return slug, nil }
	return s.Reserve(p, now)
}

// WithMaxSnapshotBytes overrides the 16 MiB snapshot size limit (for tests).
func WithMaxSnapshotBytes(maxBytes int) Option {
	return func(s *Store) {
		if maxBytes > 0 {
			s.maxSnapshotBytes = maxBytes
		}
	}
}

func initTestDir(t *testing.T) (string, VerificationReport) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "namestore")
	rep, err := Init(dir)
	if err != nil {
		t.Fatalf("Init(%q): %v", dir, err)
	}
	return dir, rep
}

func testReserveParams(client string) ReserveParams {
	nonce, _ := agentpki.RandomNonce()
	return ReserveParams{
		Client:     client,
		LeafSPKI:   "sha256:" + strings.Repeat("a", 64),
		IssuerSPKI: "sha256:" + strings.Repeat("b", 64),
		Nonce:      nonce,
	}
}

func TestInitOpenVerifyAndFlock(t *testing.T) {
	dir, initRep := initTestDir(t)
	if err := ValidateNamespaceID(initRep.NamespaceID); err != nil {
		t.Fatalf("invalid generated namespace ID: %v", err)
	}
	if initRep.Revision != 0 {
		t.Fatalf("initial revision = %d, want 0", initRep.Revision)
	}

	if _, err := Init(dir); err == nil {
		t.Fatal("Init succeeded over existing snapshot")
	}

	ver, err := Verify(dir)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if ver.NamespaceID != initRep.NamespaceID || ver.Revision != 0 || ver.SHA256 != initRep.SHA256 {
		t.Fatalf("Verify mismatch: %+v vs %+v", ver, initRep)
	}

	otherID := "ns_00000000000000000000000000000001"
	if otherID == initRep.NamespaceID {
		otherID = "ns_00000000000000000000000000000002"
	}
	if _, err := Open(dir, otherID); !errors.Is(err, ErrNamespaceMismatch) {
		t.Fatalf("Open with wrong namespace ID = %v, want ErrNamespaceMismatch", err)
	}

	s, err := Open(dir, initRep.NamespaceID)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if _, err := Open(dir, initRep.NamespaceID); !errors.Is(err, ErrLockedByOther) {
		t.Fatalf("second Open = %v, want ErrLockedByOther", err)
	}
	if _, err := Verify(dir); !errors.Is(err, ErrLockedByOther) {
		t.Fatalf("Verify while writer active = %v, want ErrLockedByOther", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := Verify(dir); err != nil {
		t.Fatalf("Verify after Close: %v", err)
	}
}

func TestRejectsMissingLockCorruptSchemaAndBadPermissions(t *testing.T) {
	base := t.TempDir()
	nsID := "ns_0123456789abcdef0123456789abcdef"

	// Missing dir never creates state.
	missingDir := filepath.Join(base, "does-not-exist")
	if _, err := Open(missingDir, nsID); err == nil {
		t.Fatal("Open succeeded on missing dir")
	}
	if _, err := os.Stat(missingDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("Open created missing dir")
	}

	// Empty dir without lock/snapshot fails without creating files.
	emptyDir := filepath.Join(base, "empty")
	if err := os.Mkdir(emptyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(emptyDir, nsID); err == nil {
		t.Fatal("Open succeeded on empty dir")
	}
	if entries, _ := os.ReadDir(emptyDir); len(entries) != 0 {
		t.Fatalf("Open created files in uninitialized dir: %v", entries)
	}

	// Missing lock file must be rejected by Verify, Open, AND Init (never silently recreated!).
	dir, rep := initTestDir(t)
	lockPath := filepath.Join(dir, LockFilename)
	if err := os.Remove(lockPath); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(dir); err == nil {
		t.Fatal("Verify succeeded with missing lock file")
	}
	if _, err := Open(dir, rep.NamespaceID); err == nil {
		t.Fatal("Open succeeded with missing lock file")
	}
	if _, err := Init(dir); err == nil {
		t.Fatal("Init succeeded on existing namespace directory with missing lock file")
	}
	if _, err := os.Stat(lockPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("Open or failed Init recreated missing lock file")
	}

	// Restore initialized store to test corrupt JSON fixtures on BOTH Verify and Open.
	dir2, rep2 := initTestDir(t)
	snapPath := filepath.Join(dir2, SnapshotFilename)
	badSnapshots := map[string]string{
		"missing_slugs": fmt.Sprintf(
			`{"version":1,"namespace_id":%q,"revision":1,"clients":{},"enrollments":{}}`,
			rep2.NamespaceID,
		),
		"null_slugs": fmt.Sprintf(
			`{"version":1,"namespace_id":%q,"revision":1,"slugs":null,"clients":{},"enrollments":{}}`,
			rep2.NamespaceID,
		),
		"missing_revision": fmt.Sprintf(
			`{"version":1,"namespace_id":%q,"slugs":{},"clients":{},"enrollments":{}}`,
			rep2.NamespaceID,
		),
		"missing_enrollments": fmt.Sprintf(
			`{"version":1,"namespace_id":%q,"revision":0,"slugs":{},"clients":{}}`,
			rep2.NamespaceID,
		),
		"duplicate_keys": fmt.Sprintf(
			`{"version":1,"namespace_id":%q,"revision":0,"revision":1,"slugs":{},"clients":{},"enrollments":{}}`,
			rep2.NamespaceID,
		),
		"introduced_sum_mismatch": fmt.Sprintf(
			`{"version":1,"namespace_id":%q,"revision":1,"slugs":{"app":1},"clients":{"client-a":{"introduced_slugs":0,"has_watermark":true,"watermark_unix_nano":100}},"enrollments":{}}`,
			rep2.NamespaceID,
		),
		"watermark_without_flag": fmt.Sprintf(
			`{"version":1,"namespace_id":%q,"revision":1,"slugs":{},"clients":{"client-a":{"introduced_slugs":0,"watermark_unix_nano":100}},"enrollments":{}}`,
			rep2.NamespaceID,
		),
		"orphaned_enrollment": fmt.Sprintf(
			`{"version":1,"namespace_id":%q,"revision":1,"slugs":{"app":1},"clients":{"client-a":{"introduced_slugs":1,"has_watermark":true,"watermark_unix_nano":100,"has_cutoff":false,"cutoff_unix_nano":0,"removed":false}},"enrollments":{"app-2":{"client":"client-a","enrolled_at_unix_nano":100,"nonce_hex":"%s","leaf_spki":"sha256:%s","issuer_spki":"sha256:%s"}}}`,
			rep2.NamespaceID, strings.Repeat("a", 32), strings.Repeat("b", 64), strings.Repeat("c", 64),
		),
		"unknown_field": fmt.Sprintf(
			`{"version":1,"namespace_id":%q,"revision":0,"slugs":{},"clients":{},"enrollments":{},"extra":1}`,
			rep2.NamespaceID,
		),
		"case_insensitive_slugs": fmt.Sprintf(
			`{"version":1,"namespace_id":%q,"revision":0,"Slugs":{},"clients":{},"enrollments":{}}`,
			rep2.NamespaceID,
		),
		"case_insensitive_revision": fmt.Sprintf(
			`{"version":1,"namespace_id":%q,"REVISION":0,"slugs":{},"clients":{},"enrollments":{}}`,
			rep2.NamespaceID,
		),
		"omitted_nested_enrolled_at": fmt.Sprintf(
			`{"version":1,"namespace_id":%q,"revision":1,"slugs":{"app":1},"clients":{"client-a":{"introduced_slugs":1,"has_watermark":true,"watermark_unix_nano":100,"has_cutoff":false,"cutoff_unix_nano":0,"removed":false}},"enrollments":{"app":{"client":"client-a","nonce_hex":"%s","leaf_spki":"sha256:%s","issuer_spki":"sha256:%s"}}}`,
			rep2.NamespaceID, strings.Repeat("a", 32), strings.Repeat("b", 64), strings.Repeat("c", 64),
		),
		"null_nested_enrolled_at": fmt.Sprintf(
			`{"version":1,"namespace_id":%q,"revision":1,"slugs":{"app":1},"clients":{"client-a":{"introduced_slugs":1,"has_watermark":true,"watermark_unix_nano":100,"has_cutoff":false,"cutoff_unix_nano":0,"removed":false}},"enrollments":{"app":{"client":"client-a","enrolled_at_unix_nano":null,"nonce_hex":"%s","leaf_spki":"sha256:%s","issuer_spki":"sha256:%s"}}}`,
			rep2.NamespaceID, strings.Repeat("a", 32), strings.Repeat("b", 64), strings.Repeat("c", 64),
		),
		"non_canonical_whitespace": fmt.Sprintf(
			`{ "version": 1, "namespace_id": %q, "revision": 0, "slugs": {}, "clients": {}, "enrollments": {} }`,
			rep2.NamespaceID,
		),
		"dropped_enrollment_record": fmt.Sprintf(
			"{\n  \"version\": 1,\n  \"namespace_id\": %q,\n  \"revision\": 2,\n  \"slugs\": {\n    \"app\": 2\n  },\n  \"clients\": {\n    \"client-a\": {\n      \"introduced_slugs\": 1,\n      \"has_watermark\": true,\n      \"watermark_unix_nano\": 100,\n      \"has_cutoff\": false,\n      \"cutoff_unix_nano\": 0,\n      \"removed\": false\n    }\n  },\n  \"enrollments\": {\n    \"app\": {\n      \"client\": \"client-a\",\n      \"enrolled_at_unix_nano\": 100,\n      \"nonce_hex\": \"%s\",\n      \"leaf_spki\": \"sha256:%s\",\n      \"issuer_spki\": \"sha256:%s\"\n    }\n  }\n}\n",
			rep2.NamespaceID, strings.Repeat("a", 32), strings.Repeat("b", 64), strings.Repeat("c", 64),
		),
		"explicit_zero_compacted": fmt.Sprintf(
			"{\n  \"version\": 1,\n  \"namespace_id\": %q,\n  \"revision\": 0,\n  \"compacted_enrollments\": 0,\n  \"slugs\": {},\n  \"clients\": {},\n  \"enrollments\": {}\n}\n",
			rep2.NamespaceID,
		),
		"rev0_nonzero_compacted": fmt.Sprintf(
			"{\n  \"version\": 1,\n  \"namespace_id\": %q,\n  \"revision\": 0,\n  \"compacted_enrollments\": 1,\n  \"slugs\": {},\n  \"clients\": {},\n  \"enrollments\": {}\n}\n",
			rep2.NamespaceID,
		),
		"compacted_exceeds_allocated": fmt.Sprintf(
			"{\n  \"version\": 1,\n  \"namespace_id\": %q,\n  \"revision\": 2,\n  \"compacted_enrollments\": 2,\n  \"slugs\": {\n    \"app\": 2\n  },\n  \"clients\": {\n    \"client-a\": {\n      \"introduced_slugs\": 1,\n      \"has_watermark\": true,\n      \"watermark_unix_nano\": 100,\n      \"has_cutoff\": false,\n      \"cutoff_unix_nano\": 0,\n      \"removed\": false\n    }\n  },\n  \"enrollments\": {\n    \"app\": {\n      \"client\": \"client-a\",\n      \"enrolled_at_unix_nano\": 100,\n      \"nonce_hex\": \"%s\",\n      \"leaf_spki\": \"sha256:%s\",\n      \"issuer_spki\": \"sha256:%s\"\n    }\n  }\n}\n",
			rep2.NamespaceID, strings.Repeat("a", 32), strings.Repeat("b", 64), strings.Repeat("c", 64),
		),
		"introduced_without_watermark": fmt.Sprintf(
			"{\n  \"version\": 1,\n  \"namespace_id\": %q,\n  \"revision\": 1,\n  \"slugs\": {\n    \"app\": 1\n  },\n  \"clients\": {\n    \"client-a\": {\n      \"introduced_slugs\": 1,\n      \"has_watermark\": false,\n      \"watermark_unix_nano\": 0,\n      \"has_cutoff\": false,\n      \"cutoff_unix_nano\": 0,\n      \"removed\": false\n    }\n  },\n  \"enrollments\": {}\n}\n",
			rep2.NamespaceID,
		),
		"counters_exceed_revision": fmt.Sprintf(
			"{\n  \"version\": 1,\n  \"namespace_id\": %q,\n  \"revision\": 1,\n  \"slugs\": {\n    \"app\": 2\n  },\n  \"clients\": {\n    \"client-a\": {\n      \"introduced_slugs\": 1,\n      \"has_watermark\": true,\n      \"watermark_unix_nano\": 100,\n      \"has_cutoff\": false,\n      \"cutoff_unix_nano\": 0,\n      \"removed\": false\n    }\n  },\n  \"enrollments\": {}\n}\n",
			rep2.NamespaceID,
		),
	}
	for name, content := range badSnapshots {
		t.Run(name, func(t *testing.T) {
			if err := os.WriteFile(snapPath, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := Verify(dir2); err == nil {
				t.Errorf("Verify accepted corrupt snapshot %q", name)
			}
			if _, err := Open(dir2, rep2.NamespaceID); err == nil {
				t.Errorf("Open accepted corrupt snapshot %q", name)
			}
		})
	}

	// Verify legitimate pre-1970 (1960) and Unix epoch zero timestamps round-trip cleanly on Verify and Open.
	dirEpoch, repEpoch := initTestDir(t)
	sEpoch, err := Open(dirEpoch, repEpoch.NamespaceID)
	if err != nil {
		t.Fatal(err)
	}
	preEpoch := time.Date(1960, 1, 1, 0, 0, 0, 0, time.UTC)
	if _, err := reserveSlug(sEpoch, testReserveParams("client-a"), "preepoch", func() time.Time { return preEpoch }); err != nil {
		t.Fatalf("Reserve at 1960 failed: %v", err)
	}
	epochZero := time.Unix(0, 0).UTC()
	if _, err := reserveSlug(sEpoch, testReserveParams("client-a"), "epoch", func() time.Time { return epochZero }); err != nil {
		t.Fatalf("Reserve at Unix epoch zero failed: %v", err)
	}
	if err := sEpoch.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(dirEpoch); err != nil {
		t.Fatalf("Verify after 1960 + epoch zero failed: %v", err)
	}
	sEpochReopen, err := Open(dirEpoch, repEpoch.NamespaceID)
	if err != nil {
		t.Fatalf("Open after 1960 + epoch zero failed: %v", err)
	}
	_ = sEpochReopen.Close()

	// Bad permissions and symlink dir rejected.
	dir3, rep3 := initTestDir(t)
	if err := os.Chmod(dir3, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir3, rep3.NamespaceID); err == nil {
		t.Fatal("Open accepted 0755 dir")
	}
	_ = os.Chmod(dir3, 0o700)
	symDir := filepath.Join(base, "sym")
	if err := os.Symlink(dir3, symDir); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(symDir, rep3.NamespaceID); err == nil {
		t.Fatal("Open accepted symlink dir")
	}
}

func TestConcurrentReservationRacesAndEnrollmentLookup(t *testing.T) {
	dir, rep := initTestDir(t)
	s, err := Open(dir, rep.NamespaceID)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	var tick atomic.Int64
	tick.Store(time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC).UnixNano())
	clock := func() time.Time {
		return time.Unix(0, tick.Add(1000)).UTC()
	}

	const goroutines = 20
	s.pickName = func() (string, error) { return "shared-slug", nil }
	var wg sync.WaitGroup
	names := make(chan string, goroutines*2)
	errCh := make(chan error, goroutines*2)

	for range goroutines {
		wg.Add(2)
		go func() {
			defer wg.Done()
			res, err := s.Reserve(testReserveParams("client-a"), clock)
			if err != nil {
				errCh <- err
				return
			}
			names <- res.Name
		}()
		go func() {
			defer wg.Done()
			res, err := s.Reserve(testReserveParams("client-b"), clock)
			if err != nil {
				errCh <- err
				return
			}
			names <- res.Name
		}()
	}
	wg.Wait()
	close(names)
	close(errCh)

	for err := range errCh {
		t.Fatalf("concurrent Reserve error: %v", err)
	}
	seen := make(map[string]struct{})
	for n := range names {
		if _, dup := seen[n]; dup {
			t.Fatalf("duplicate reserved name %q", n)
		}
		seen[n] = struct{}{}
	}
	if len(seen) != goroutines*2 {
		t.Fatalf("got %d unique names, want %d", len(seen), goroutines*2)
	}
	// Verify the exact set of allocated names: bare slug, then -2..-N.
	if _, ok := seen["shared-slug"]; !ok {
		t.Fatalf("missing bare first enrollment shared-slug in %v", seen)
	}
	for i := 2; i <= goroutines*2; i++ {
		want := fmt.Sprintf("shared-slug-%d", i)
		if _, ok := seen[want]; !ok {
			t.Fatalf("missing concurrent enrollment %q", want)
		}
	}

	// Verify enrollment lookup survives restart with identical key/issuer/nonce claims.
	enr, ok := s.LookupEnrollment("shared-slug")
	if !ok || enr.Name != "shared-slug" {
		t.Fatalf("LookupEnrollment = (%+v, %v)", enr, ok)
	}

	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s2, err := Open(dir, rep.NamespaceID)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()

	enr2, ok := s2.LookupEnrollment("shared-slug")
	if !ok || enr2 != enr {
		t.Fatalf("post-restart LookupEnrollment = (%+v, %v), want %+v", enr2, ok, enr)
	}
	// Post-restart reservation continues monotonically without reusing numbers.
	afterRestart, err := reserveSlug(s2, testReserveParams("client-a"), "shared-slug", clock)
	wantNext := fmt.Sprintf("shared-slug-%d", goroutines*2+1)
	if err != nil || afterRestart.Name != wantNext {
		t.Fatalf("post-restart Reserve = (%+v, %v), want %q", afterRestart, err, wantNext)
	}
}

func TestReservePrefersFreshNamesAndNeverRepeatsAcrossRestart(t *testing.T) {
	dir, rep := initTestDir(t)
	s, err := Open(dir, rep.NamespaceID)
	if err != nil {
		t.Fatal(err)
	}
	nowNs := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC).UnixNano()
	clock := func() time.Time {
		nowNs += 100
		return time.Unix(0, nowNs).UTC()
	}
	script := func(slugs ...string) {
		i := 0
		s.pickName = func() (string, error) {
			slug := slugs[i%len(slugs)]
			i++
			return slug, nil
		}
	}

	script("calm-otter")
	if res, err := s.Reserve(testReserveParams("client-a"), clock); err != nil || res.Name != "calm-otter" {
		t.Fatalf("first Reserve = (%+v, %v), want calm-otter", res, err)
	}
	// A used pick is passed over while a later pick is fresh.
	script("calm-otter", "bold-fox")
	if res, err := s.Reserve(testReserveParams("client-b"), clock); err != nil || res.Name != "bold-fox" {
		t.Fatalf("second Reserve = (%+v, %v), want bold-fox", res, err)
	}
	// Every pick used: the first used pick gets the next suffix.
	script("calm-otter", "bold-fox")
	if res, err := s.Reserve(testReserveParams("client-a"), clock); err != nil || res.Name != "calm-otter-2" {
		t.Fatalf("third Reserve = (%+v, %v), want calm-otter-2", res, err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	s2, err := Open(dir, rep.NamespaceID)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	s2.pickName = func() (string, error) { return "calm-otter", nil }
	if res, err := s2.Reserve(testReserveParams("client-b"), clock); err != nil || res.Name != "calm-otter-3" {
		t.Fatalf("Reserve after restart = (%+v, %v), want calm-otter-3", res, err)
	}

	// The default picker hands out valid, distinct, unsuffixed names, and a
	// restart never makes it repeat one.
	s2.pickName = agentname.Random
	seen := map[string]bool{"calm-otter": true, "bold-fox": true, "calm-otter-2": true, "calm-otter-3": true}
	for round := range 2 {
		for range 100 {
			res, err := s2.Reserve(testReserveParams("client-a"), clock)
			if err != nil {
				t.Fatal(err)
			}
			if seen[res.Name] {
				t.Fatalf("name %q handed out twice", res.Name)
			}
			seen[res.Name] = true
			if slug, seq, err := agentpki.ValidateName(res.Name); err != nil || slug != res.Name || seq != 0 {
				t.Fatalf("default picker gave %q (slug %q, seq %d, err %v), want an unsuffixed name", res.Name, slug, seq, err)
			}
		}
		if round == 0 {
			if err := s2.Close(); err != nil {
				t.Fatal(err)
			}
			if s2, err = Open(dir, rep.NamespaceID); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func TestReserveRejectsPickerErrors(t *testing.T) {
	dir, rep := initTestDir(t)
	pickErr := errors.New("no randomness")
	s, err := Open(dir, rep.NamespaceID, WithNamePicker(func() (string, error) { return "", pickErr }))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	clock := func() time.Time { return time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC) }
	if _, err := s.Reserve(testReserveParams("client-a"), clock); !errors.Is(err, pickErr) {
		t.Fatalf("Reserve = %v, want the picker error", err)
	}
	if got := s.Inspect(); got.Revision != 0 {
		t.Fatalf("failed pick mutated store: %+v", got)
	}
}

func TestSnapshotSizeBoundRejectsBeforeWriteWithoutFencing(t *testing.T) {
	dir, rep := initTestDir(t)
	s, err := Open(dir, rep.NamespaceID, WithMaxSnapshotBytes(1200))
	if err != nil {
		t.Fatal(err)
	}
	nowNs := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC).UnixNano()
	clock := func() time.Time {
		nowNs += 100
		return time.Unix(0, nowNs).UTC()
	}

	// First reservation fits cleanly.
	if _, err := reserveSlug(s, testReserveParams("client-a"), "one", clock); err != nil {
		t.Fatalf("first reserve: %v", err)
	}

	// Subsequent reservations eventually hit ErrSnapshotTooLarge BEFORE writing
	// without fencing the store!
	hitCap := false
	for i := range 20 {
		_, err := reserveSlug(s, testReserveParams("client-a"), fmt.Sprintf("slug%d", i), clock)
		if errors.Is(err, ErrSnapshotTooLarge) {
			hitCap = true
			break
		}
		if err != nil {
			t.Fatalf("unexpected error before size cap: %v", err)
		}
	}
	if !hitCap {
		t.Fatal("expected ErrSnapshotTooLarge")
	}
	if s.IsFenced() {
		t.Fatal("deterministic ErrSnapshotTooLarge must not fence the store")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	// Reopen succeeds cleanly with the last valid snapshot!
	s2, err := Open(dir, rep.NamespaceID, WithMaxSnapshotBytes(1200))
	if err != nil {
		t.Fatalf("reopen after ErrSnapshotTooLarge failed: %v", err)
	}
	_ = s2.Close()
}

func TestCutoffNeverUsedClientRemovalAndClockRange(t *testing.T) {
	dir, rep := initTestDir(t)
	s, err := Open(dir, rep.NamespaceID)
	if err != nil {
		t.Fatal(err)
	}

	// Out-of-range clock sample (year 2500) refused before mutation.
	farFuture := func() time.Time { return time.Date(2500, 1, 1, 0, 0, 0, 0, time.UTC) }
	if _, err := reserveSlug(s, testReserveParams("client-a"), "work", farFuture); !errors.Is(err, ErrClockOutOfRange) {
		t.Fatalf("far-future clock = %v, want ErrClockOutOfRange", err)
	}

	// Never-used client: add -> remove -> restart -> re-add MUST require fresh cutoff!
	if err := s.CommitConfigState(map[string]ClientCutoffSpec{
		"never-used": {HasCutoff: false},
	}); err != nil {
		t.Fatalf("add never-used: %v", err)
	}
	if err := s.CommitConfigState(map[string]ClientCutoffSpec{}); err != nil {
		t.Fatalf("remove never-used: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s2, err := Open(dir, rep.NamespaceID)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()

	if err := s2.CommitConfigState(map[string]ClientCutoffSpec{
		"never-used": {HasCutoff: false},
	}); !errors.Is(err, ErrReaddCutoff) {
		t.Fatalf("re-add never-used without cutoff = %v, want ErrReaddCutoff", err)
	}
	freshCutoff := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC).UnixNano()
	if err := s2.CommitConfigState(map[string]ClientCutoffSpec{
		"never-used": {HasCutoff: true, CutoffUnixNano: freshCutoff},
	}); err != nil {
		t.Fatalf("re-add never-used with fresh cutoff: %v", err)
	}
}

func TestUncertainIOFenceSurvivesRestartUntilOpenRecovered(t *testing.T) {
	stages := []string{"write", "syncFile", "rename", "syncDir"}
	for _, stage := range stages {
		t.Run(stage, func(t *testing.T) {
			dir, rep := initTestDir(t)
			s, err := Open(dir, rep.NamespaceID)
			if err != nil {
				t.Fatal(err)
			}

			injectedErr := fmt.Errorf("injected %s failure", stage)
			switch stage {
			case "write":
				s.ops.writeAll = func(*os.File, []byte) error { return injectedErr }
			case "syncFile":
				s.ops.syncFile = func(*os.File) error { return injectedErr }
			case "rename":
				s.ops.rename = func(string, string) error { return injectedErr }
			case "syncDir":
				s.ops.syncDir = func(string) error { return injectedErr }
			}

			clock := func() time.Time { return time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC) }
			if _, err := reserveSlug(s, testReserveParams("client-a"), "work", clock); !errors.Is(err, ErrFenced) {
				t.Fatalf("Reserve on %s failure = %v, want ErrFenced", stage, err)
			}
			if !s.IsFenced() {
				t.Fatalf("store not fenced after %s failure", stage)
			}
			// LookupEnrollment MUST also fail closed while fenced!
			if _, ok := s.LookupEnrollment("work"); ok {
				t.Fatal("LookupEnrollment returned claims while fenced")
			}
			_ = s.Close()

			// Ordinary Open after restart MUST STILL REFUSE while fenced!
			if _, err := Open(dir, rep.NamespaceID); !errors.Is(err, ErrFenced) {
				t.Fatalf("Open after restart while fenced = %v, want ErrFenced", err)
			}

			// Verify reports Fenced == true and exact on-disk checkpoint.
			ver, err := Verify(dir)
			if err != nil {
				t.Fatalf("Verify fenced store: %v", err)
			}
			if !ver.Fenced {
				t.Fatal("Verify did not report Fenced=true")
			}

			// OpenRecovered with wrong/partial checkpoint fails and keeps store fenced!
			if _, err := OpenRecovered(dir, Checkpoint{NamespaceID: ver.NamespaceID}); !errors.Is(err, ErrCheckpointMismatch) {
				t.Fatalf("OpenRecovered partial checkpoint = %v, want ErrCheckpointMismatch", err)
			}
			if _, err := Open(dir, rep.NamespaceID); !errors.Is(err, ErrFenced) {
				t.Fatalf("failed OpenRecovered cleared fence: %v", err)
			}

			// OpenRecovered with exact verified checkpoint clears fence under the retained flock!
			sRec, err := OpenRecovered(dir, Checkpoint{
				NamespaceID: ver.NamespaceID,
				Revision:    ver.Revision,
				HasRevision: true,
				SHA256:      ver.SHA256,
			})
			if err != nil {
				t.Fatalf("OpenRecovered valid checkpoint: %v", err)
			}
			if sRec.IsFenced() {
				t.Fatal("recovered store still fenced")
			}
			clockLater := func() time.Time { return time.Date(2026, 6, 1, 12, 0, 1, 0, time.UTC) }
			if _, err := reserveSlug(sRec, testReserveParams("client-a"), "after-rec", clockLater); err != nil {
				t.Fatalf("Reserve after OpenRecovered: %v", err)
			}
			_ = sRec.Close()
		})
	}
}

func TestRestoreRecoveryRejectsStaleSnapshot(t *testing.T) {
	dir, initRep := initTestDir(t)
	s, err := Open(dir, initRep.NamespaceID)
	if err != nil {
		t.Fatal(err)
	}
	nowNs := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC).UnixNano()
	clock := func() time.Time {
		nowNs += 1000
		return time.Unix(0, nowNs).UTC()
	}

	if _, err := reserveSlug(s, testReserveParams("client-a"), "app", clock); err != nil {
		t.Fatal(err)
	}
	staleSnap, err := os.ReadFile(filepath.Join(dir, SnapshotFilename))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reserveSlug(s, testReserveParams("client-a"), "app", clock); err != nil {
		t.Fatal(err)
	}
	_ = s.Close()

	finalRep, err := Verify(dir)
	if err != nil {
		t.Fatal(err)
	}
	finalCP := Checkpoint{
		NamespaceID: finalRep.NamespaceID,
		Revision:    finalRep.Revision,
		HasRevision: true,
		SHA256:      finalRep.SHA256,
	}

	// Restore intact stale snapshot: OpenRecovered with finalCP MUST reject it!
	if err := os.WriteFile(filepath.Join(dir, SnapshotFilename), staleSnap, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenRecovered(dir, finalCP); !errors.Is(err, ErrCheckpointMismatch) {
		t.Fatalf("OpenRecovered on stale restore = %v, want ErrCheckpointMismatch", err)
	}
}

func TestGlobalSlugCapReusesKnownSlugsUntilNamesRunOut(t *testing.T) {
	dir, rep := initTestDir(t)
	s, err := Open(dir, rep.NamespaceID, WithMaxGlobalSlugs(2))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	nowNs := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC).UnixNano()
	clock := func() time.Time {
		nowNs += 100
		return time.Unix(0, nowNs).UTC()
	}

	if _, err := reserveSlug(s, testReserveParams("client-a"), "s2", clock); err != nil {
		t.Fatal(err)
	}
	if _, err := reserveSlug(s, testReserveParams("client-b"), "s1", clock); err != nil {
		t.Fatal(err)
	}
	// The cap is reached and no pick is a known slug: the first known slug
	// in sorted order gets the next suffix.
	if res, err := reserveSlug(s, testReserveParams("client-c"), "s3", clock); err != nil || res.Name != "s1-2" {
		t.Fatalf("Reserve at slug cap = (%+v, %v), want s1-2", res, err)
	}

	// Simulate s1 at MaxNameSeq (99999999): it allocates its final name,
	// then s2 takes over, and with both exhausted no name is left.
	s.mu.Lock()
	s.snap.Slugs["s1"] = agentpki.MaxNameSeq
	s.snap.Revision = uint64(agentpki.MaxNameSeq) * 3
	s.mu.Unlock()
	last, err := reserveSlug(s, testReserveParams("client-a"), "s1", clock)
	if err != nil || last.Name != "s1-100000000" {
		t.Fatalf("final seq Reserve = (%+v, %v), want s1-100000000", last, err)
	}
	if res, err := reserveSlug(s, testReserveParams("client-a"), "s1", clock); err != nil || res.Name != "s2-2" {
		t.Fatalf("Reserve after s1 ran out = (%+v, %v), want s2-2", res, err)
	}
	s.mu.Lock()
	s.snap.Slugs["s2"] = agentpki.MaxNameSeq + 1
	s.mu.Unlock()
	if _, err := reserveSlug(s, testReserveParams("client-a"), "s1", clock); !errors.Is(err, ErrNamesExhausted) {
		t.Fatalf("Reserve with every slug exhausted = %v, want ErrNamesExhausted", err)
	}
}

func TestWriteAheadFenceAndRetainedHandleRecovery(t *testing.T) {
	clock := func() time.Time { return time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC) }

	// 1a. Definite pre-mutation refusal (read-only dir before marker creation) returns
	//     ErrWriteRefused (NOT ErrFenced), leaves snapshot untouched and no marker on disk,
	//     and allows clean reopen after permissions are restored.
	dirRO, repRO := initTestDir(t)
	sRO, err := Open(dirRO, repRO.NamespaceID)
	if err != nil {
		t.Fatal(err)
	}
	origRO, err := os.ReadFile(filepath.Join(dirRO, SnapshotFilename))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dirRO, 0o500); err != nil {
		t.Fatal(err)
	}
	roErr := sRO.CommitConfigState(map[string]ClientCutoffSpec{
		"client-a": {HasCutoff: true, CutoffUnixNano: clock().UnixNano()},
	})
	_ = os.Chmod(dirRO, 0o700)
	if !errors.Is(roErr, ErrWriteRefused) || errors.Is(roErr, ErrFenced) {
		t.Fatalf("CommitConfigState on read-only dir = %v, want ErrWriteRefused (not ErrFenced)", roErr)
	}
	if sRO.IsFenced() {
		t.Fatal("definite pre-mutation refusal must not mark store fenced")
	}
	if fenced, err := hasFencedMarker(dirRO); err != nil || fenced {
		t.Fatalf("unexpected marker on read-only refusal: (%v, %v)", fenced, err)
	}
	afterRO, err := os.ReadFile(filepath.Join(dirRO, SnapshotFilename))
	if err != nil || string(afterRO) != string(origRO) {
		t.Fatal("snapshot.json changed after definite pre-mutation refusal")
	}
	_ = sRO.Close()
	sROReopen, err := Open(dirRO, repRO.NamespaceID)
	if err != nil {
		t.Fatalf("fresh Open after definite refusal failed: %v", err)
	}
	_ = sROReopen.Close()

	// 1b. Failure AFTER marker file exists on disk returns ErrFenced and persists across restart.
	dir1, rep1 := initTestDir(t)
	s1, err := Open(dir1, rep1.NamespaceID)
	if err != nil {
		t.Fatal(err)
	}
	origSnap, err := os.ReadFile(filepath.Join(dir1, SnapshotFilename))
	if err != nil {
		t.Fatal(err)
	}
	s1.ops.writeFence = func(d string) error {
		_ = os.WriteFile(filepath.Join(d, FencedFilename), []byte("dirty\n"), 0o600)
		return errors.New("injected writeFence fsync failure")
	}
	if _, err := reserveSlug(s1, testReserveParams("client-a"), "work", clock); !errors.Is(err, ErrFenced) {
		t.Fatalf("Reserve on post-create writeFence failure = %v, want ErrFenced", err)
	}
	if !s1.IsFenced() {
		t.Fatal("store not fenced after post-create writeFence failure")
	}
	afterSnap, err := os.ReadFile(filepath.Join(dir1, SnapshotFilename))
	if err != nil {
		t.Fatal(err)
	}
	if string(afterSnap) != string(origSnap) {
		t.Fatal("snapshot.json was mutated despite writeFence failure")
	}
	_ = s1.Close()
	if _, err := Open(dir1, rep1.NamespaceID); !errors.Is(err, ErrFenced) {
		t.Fatalf("fresh Open after marker creation failure = %v, want ErrFenced", err)
	}

	// 2. Failure unlinking the fence marker after snapshot commit leaves fenced marker on disk,
	//    fences both running handle and fresh Open, and RecoverWithCheckpoint requires all three fields.
	dir2, rep2 := initTestDir(t)
	s2, err := Open(dir2, rep2.NamespaceID)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()

	origRemove := s2.ops.removeFence
	s2.ops.removeFence = func(string) error { return errors.New("injected removeFence failure") }
	if _, err := reserveSlug(s2, testReserveParams("client-a"), "work", clock); !errors.Is(err, ErrFenced) {
		t.Fatalf("Reserve on removeFence failure = %v, want ErrFenced", err)
	}
	if !s2.IsFenced() {
		t.Fatal("store not fenced after removeFence failure")
	}
	if fencedOnDisk, err := hasFencedMarker(dir2); err != nil || !fencedOnDisk {
		t.Fatalf("expected durable fenced marker on disk, got (%v, %v)", fencedOnDisk, err)
	}

	// Restore working removeFence for recovery.
	s2.ops.removeFence = origRemove

	// Partial / wrong checkpoint on retained handle MUST fail without clearing fence.
	if err := s2.RecoverWithCheckpoint(Checkpoint{NamespaceID: rep2.NamespaceID}); !errors.Is(err, ErrCheckpointMismatch) {
		t.Fatalf("RecoverWithCheckpoint partial = %v, want ErrCheckpointMismatch", err)
	}
	if err := s2.RecoverWithCheckpoint(Checkpoint{
		NamespaceID: rep2.NamespaceID,
		Revision:    0, // stale: on-disk snapshot already advanced to revision 1
		HasRevision: true,
		SHA256:      rep2.SHA256,
	}); !errors.Is(err, ErrCheckpointMismatch) {
		t.Fatalf("RecoverWithCheckpoint stale = %v, want ErrCheckpointMismatch", err)
	}
	if !s2.IsFenced() {
		t.Fatal("failed RecoverWithCheckpoint cleared in-memory fence")
	}

	// Compute exact on-disk checkpoint and recover under the retained flock.
	raw, err := readSnapshotFile(dir2, DefaultMaxSnapshotBytes)
	if err != nil {
		t.Fatal(err)
	}
	diskSnap, diskDigest, err := parseAndValidateSnapshot(raw, DefaultMaxGlobalSlugs, DefaultMaxSnapshotBytes)
	if err != nil {
		t.Fatal(err)
	}
	if err := s2.RecoverWithCheckpoint(Checkpoint{
		NamespaceID: diskSnap.NamespaceID,
		Revision:    diskSnap.Revision,
		HasRevision: true,
		SHA256:      diskDigest,
	}); err != nil {
		t.Fatalf("RecoverWithCheckpoint valid: %v", err)
	}
	if s2.IsFenced() {
		t.Fatal("store still fenced after valid RecoverWithCheckpoint")
	}
	if fencedOnDisk, err := hasFencedMarker(dir2); err != nil || fencedOnDisk {
		t.Fatalf("expected fenced marker cleared, got (%v, %v)", fencedOnDisk, err)
	}
	if _, err := reserveSlug(s2, testReserveParams("client-a"), "work", func() time.Time { return clock().Add(time.Second) }); err != nil {
		t.Fatalf("Reserve after RecoverWithCheckpoint: %v", err)
	}

	// 3. Failure in the trailing post-unlink directory fsync AFTER snapshot commit and real unlink:
	//    single commit point already succeeded, so retained handle and fresh Open BOTH observe the committed revision!
	dir3, rep3 := initTestDir(t)
	s3, err := Open(dir3, rep3.NamespaceID)
	if err != nil {
		t.Fatal(err)
	}
	s3.ops.syncAfterUnlink = func(string) error { return errors.New("injected post-unlink syncDir failure") }
	if err := s3.CommitConfigState(map[string]ClientCutoffSpec{
		"client-a": {HasCutoff: true, CutoffUnixNano: clock().UnixNano()},
	}); err != nil {
		t.Fatalf("CommitConfigState with post-unlink sync failure = %v, want nil (already committed)", err)
	}
	if s3.IsFenced() || s3.Inspect().Revision != 1 {
		t.Fatalf("retained handle after post-unlink sync failure: fenced=%v rev=%d, want false/1", s3.IsFenced(), s3.Inspect().Revision)
	}
	_ = s3.Close()
	ver3, err := Verify(dir3)
	if err != nil || ver3.Revision != 1 || ver3.Fenced {
		t.Fatalf("Verify after post-unlink sync failure = (%+v, %v), want rev=1 fenced=false", ver3, err)
	}
	s3Reopen, err := Open(dir3, rep3.NamespaceID)
	if err != nil || s3Reopen.Inspect().Revision != 1 {
		t.Fatalf("Open after post-unlink sync failure = (%v, %v), want rev=1", s3Reopen, err)
	}
	_ = s3Reopen.Close()
}

func TestConfigGrowthReservesWorstCaseCutoffSpace(t *testing.T) {
	dir, rep := initTestDir(t)
	// Tight budget with ZERO enrollments: registering clients must reserve worst-case
	// cutoff/watermark bytes so adding cutoffs or removals to every admitted client ALWAYS fits.
	s, err := Open(dir, rep.NamespaceID, WithMaxSnapshotBytes(1100))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	specs := map[string]ClientCutoffSpec{}
	admitted := 0
	for i := range 20 {
		name := fmt.Sprintf("client-%d", i)
		candidate := make(map[string]ClientCutoffSpec, len(specs)+1)
		for k, v := range specs {
			candidate[k] = v
		}
		candidate[name] = ClientCutoffSpec{HasCutoff: false}
		if err := s.CommitConfigState(candidate); err != nil {
			if errors.Is(err, ErrSnapshotTooLarge) {
				break
			}
			t.Fatalf("unexpected error registering %s: %v", name, err)
		}
		specs = candidate
		admitted++
	}
	if admitted == 0 {
		t.Fatal("expected at least one client admitted")
	}

	// Now set worst-case length cutoffs (math.MinInt64 = 20-byte JSON integer) on EVERY
	// admitted client! Must succeed without ErrSnapshotTooLarge!
	withCutoffs := make(map[string]ClientCutoffSpec, len(specs))
	for name := range specs {
		withCutoffs[name] = ClientCutoffSpec{HasCutoff: true, CutoffUnixNano: math.MinInt64}
	}
	if err := s.CommitConfigState(withCutoffs); err != nil {
		t.Fatalf("worst-case cutoffs on %d admitted clients failed: %v", admitted, err)
	}
	// Marking all admitted clients removed must also succeed.
	if err := s.CommitConfigState(map[string]ClientCutoffSpec{}); err != nil {
		t.Fatalf("removing all admitted clients failed: %v", err)
	}
}

func TestEnrollmentCapacityPreservesCutoffHeadroomWithoutPruning(t *testing.T) {
	dir, rep := initTestDir(t)
	// Tight snapshot budget (2400 bytes -> 2100 enroll budget, 300 bytes reserved cutoff headroom).
	s, err := Open(dir, rep.NamespaceID, WithMaxSnapshotBytes(2400))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	base := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	now := base
	clock := func() time.Time {
		now = now.Add(time.Second)
		return now
	}

	// Fill enrollments until Reserve hits ErrSnapshotTooLarge (7/8 cap).
	hitCap := false
	allocated := 0
	var firstName string
	for range 30 {
		res, err := reserveSlug(s, testReserveParams("client-a"), "shared", clock)
		if err != nil {
			if errors.Is(err, ErrSnapshotTooLarge) {
				hitCap = true
				break
			}
			t.Fatalf("unexpected Reserve error: %v", err)
		}
		if allocated == 0 {
			firstName = res.Name
		}
		allocated++
	}
	if !hitCap || allocated == 0 {
		t.Fatalf("expected ErrSnapshotTooLarge after >0 allocations, hitCap=%v allocated=%d", hitCap, allocated)
	}

	// Emergency cutoff and client removal via CommitConfigState MUST STILL succeed using
	// the reserved headroom, without deleting any historical enrollment records!
	cutoffNs := now.UnixNano()
	if err := s.CommitConfigState(map[string]ClientCutoffSpec{
		"client-a": {HasCutoff: true, CutoffUnixNano: cutoffNs},
	}); err != nil {
		t.Fatalf("CommitConfigState cutoff at enrollment capacity failed: %v", err)
	}
	if err := s.CommitConfigState(map[string]ClientCutoffSpec{}); err != nil {
		t.Fatalf("CommitConfigState removal at enrollment capacity failed: %v", err)
	}
	if _, ok := s.LookupEnrollment(firstName); !ok {
		t.Fatalf("historical enrollment %q was unexpectedly deleted", firstName)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(dir); err != nil {
		t.Fatalf("Verify after cutoff/removal with preserved enrollment records failed: %v", err)
	}
}

func TestEnrollmentEntryBytesAccuracy(t *testing.T) {
	base := &Snapshot{
		Version:              SnapshotVersion,
		NamespaceID:          "ns_0123456789abcdef0123456789abcdef",
		Revision:             2,
		CompactedEnrollments: 0,
		Slugs:                map[string]uint32{"app": 2},
		Clients: map[string]ClientRecord{
			"client-a": {IntroducedSlugs: 1, HasWatermark: true, WatermarkUnixNano: 1780315201000000000},
		},
		Enrollments: map[string]EnrollmentRecord{},
	}
	baseRaw, _, err := encodeSnapshot(base, DefaultMaxSnapshotBytes)
	if err != nil {
		t.Fatal(err)
	}
	withEnr := base.clone()
	withEnr.Enrollments["app"] = EnrollmentRecord{
		Client:             "client-a",
		EnrolledAtUnixNano: 1780315201000000000,
		NonceHex:           strings.Repeat("a", 32),
		LeafSPKI:           "sha256:" + strings.Repeat("b", 64),
		IssuerSPKI:         "sha256:" + strings.Repeat("c", 64),
	}
	withEnr.Enrollments["app-2"] = EnrollmentRecord{
		Parent:             "app",
		PrincipalID:        "sha256:" + strings.Repeat("a", 64),
		PendingSPKI:        "sha256:" + strings.Repeat("c", 64),
		Client:             "client-a",
		EnrolledAtUnixNano: -123456789,
		NonceHex:           strings.Repeat("d", 32),
		LeafSPKI:           "sha256:" + strings.Repeat("e", 64),
		IssuerSPKI:         "sha256:" + strings.Repeat("f", 64),
	}
	fullRaw, _, err := encodeSnapshot(withEnr, DefaultMaxSnapshotBytes)
	if err != nil {
		t.Fatal(err)
	}
	est := len(baseRaw) + 3
	for name, rec := range withEnr.Enrollments {
		est += enrollmentEntryBytes(name, rec)
	}
	// Last entry omits trailing comma (1 byte), so est is exact + 1 byte.
	if est != len(fullRaw)+1 {
		t.Fatalf("enrollmentEntryBytes estimate = %d, actual+1 = %d", est, len(fullRaw)+1)
	}
}

func TestEnrollmentFairShareAndCompactionWithoutNameReuse(t *testing.T) {
	dir, rep := initTestDir(t)
	// Tight snapshot budget shared by two active clients (4800 bytes -> 4200 enroll budget,
	// ~1700 bytes per client after base header/clients/slugs -> ~4 enrollments per client).
	s, err := Open(dir, rep.NamespaceID, WithMaxSnapshotBytes(4800))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.CommitConfigState(map[string]ClientCutoffSpec{
		"client-a": {},
		"client-b": {},
	}); err != nil {
		t.Fatal(err)
	}

	const maxAge = 30 * 24 * time.Hour
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time {
		now = now.Add(time.Second)
		return now
	}
	seenNames := make(map[string]struct{})
	reserve := func(client, slug string) (Reservation, error) {
		p := testReserveParams(client)
		p.MaxIdentityAge = maxAge
		return reserveSlug(s, p, slug, clock)
	}

	// Exhaustion scenario: client-a loops enrollments until hitting its fair share.
	hitClientCap := false
	clientACount := 0
	var firstA string
	for range 30 {
		res, err := reserve("client-a", "shared")
		if err != nil {
			if errors.Is(err, ErrClientEnrollmentCap) {
				hitClientCap = true
				break
			}
			t.Fatalf("unexpected client-a Reserve error: %v", err)
		}
		if _, dup := seenNames[res.Name]; dup {
			t.Fatalf("reused name %q", res.Name)
		}
		seenNames[res.Name] = struct{}{}
		if clientACount == 0 {
			firstA = res.Name
		}
		clientACount++
	}
	if !hitClientCap || clientACount == 0 {
		t.Fatalf("expected ErrClientEnrollmentCap for client-a, hit=%v count=%d", hitClientCap, clientACount)
	}
	if s.IsFenced() {
		t.Fatal("deterministic ErrClientEnrollmentCap must not fence the store")
	}

	// client-b must still be able to enroll its full fair share unimpeded!
	clientBCount := 0
	for range clientACount {
		res, err := reserve("client-b", "shared")
		if err != nil {
			t.Fatalf("client-b Reserve #%d blocked by client-a exhaustion: %v", clientBCount, err)
		}
		if _, dup := seenNames[res.Name]; dup {
			t.Fatalf("reused name %q", res.Name)
		}
		seenNames[res.Name] = struct{}{}
		clientBCount++
	}
	if clientBCount != clientACount {
		t.Fatalf("client-b allocated %d, want %d", clientBCount, clientACount)
	}

	// Advance past max_identity_age: client-a's next Reserve compacts expired records
	// into CompactedEnrollments, reclaims capacity, and NEVER reuses an old name.
	now = now.Add(maxAge + time.Minute)
	afterExpiry, err := reserve("client-a", "shared")
	if err != nil {
		t.Fatalf("client-a Reserve after max_identity_age failed: %v", err)
	}
	if _, dup := seenNames[afterExpiry.Name]; dup {
		t.Fatalf("reused historical name %q after compaction", afterExpiry.Name)
	}
	wantSeq := uint32(clientACount + clientBCount)
	if afterExpiry.Seq != wantSeq {
		t.Fatalf("post-compaction seq = %d, want %d", afterExpiry.Seq, wantSeq)
	}
	seenNames[afterExpiry.Name] = struct{}{}
	if _, ok := s.LookupEnrollment(firstA); ok {
		t.Fatalf("expired enrollment %q still present after compaction", firstA)
	}
	insp := s.Inspect()
	if insp.EnrollmentCount != 1 || insp.CompactedEnrollments != uint64(clientACount+clientBCount) {
		t.Fatalf("Inspect after age compaction = (active=%d, compacted=%d), want (1, %d)",
			insp.EnrollmentCount, insp.CompactedEnrollments, clientACount+clientBCount)
	}
	if insp.SnapshotBytes <= 0 || insp.MaxSnapshotBytes != 4800 {
		t.Fatalf("Inspect snapshot bytes = %d/%d", insp.SnapshotBytes, insp.MaxSnapshotBytes)
	}

	// Fill client-a again, then advance client-a's cutoff: the very next Reserve
	// (1s later, well before max_identity_age) must compact pre-cutoff records
	// immediately and still never reuse names.
	for range 30 {
		res, err := reserve("client-a", "shared")
		if errors.Is(err, ErrClientEnrollmentCap) {
			break
		}
		if err != nil {
			t.Fatalf("second fill Reserve: %v", err)
		}
		seenNames[res.Name] = struct{}{}
	}
	cutoffNs := now.UnixNano()
	if err := s.CommitConfigState(map[string]ClientCutoffSpec{
		"client-a": {HasCutoff: true, CutoffUnixNano: cutoffNs},
		"client-b": {},
	}); err != nil {
		t.Fatalf("CommitConfigState cutoff: %v", err)
	}
	afterCutoff, err := reserve("client-a", "shared")
	if err != nil {
		t.Fatalf("client-a Reserve after cutoff compaction failed: %v", err)
	}
	if _, dup := seenNames[afterCutoff.Name]; dup {
		t.Fatalf("reused historical name %q after cutoff compaction", afterCutoff.Name)
	}
	if _, ok := s.LookupEnrollment(afterExpiry.Name); ok {
		t.Fatalf("pre-cutoff enrollment %q still present after cutoff compaction", afterExpiry.Name)
	}

	// Close, verify on disk, reopen, and ensure counters and non-reuse persist.
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	ver, err := Verify(dir)
	if err != nil {
		t.Fatalf("Verify after compaction: %v", err)
	}
	if ver.EnrollmentCount != 1 || ver.CompactedEnrollments == 0 || ver.SnapshotBytes <= 0 {
		t.Fatalf("unexpected Verify report after compaction: %+v", ver)
	}
	s2, err := Open(dir, rep.NamespaceID, WithMaxSnapshotBytes(4800))
	if err != nil {
		t.Fatalf("Open after compaction: %v", err)
	}
	defer s2.Close()
	p := testReserveParams("client-a")
	p.MaxIdentityAge = maxAge
	afterRestart, err := reserveSlug(s2, p, "shared", clock)
	if err != nil {
		t.Fatalf("Reserve after restart: %v", err)
	}
	if afterRestart.Seq != afterCutoff.Seq+1 {
		t.Fatalf("seq after restart = %d, want %d", afterRestart.Seq, afterCutoff.Seq+1)
	}
}

func TestCompactionCrashRecoveryAndFencing(t *testing.T) {
	stages := []string{"write", "syncFile", "rename", "syncDir", "removeFence"}
	for _, stage := range stages {
		t.Run(stage, func(t *testing.T) {
			dir, rep := initTestDir(t)
			// Tight size so the 3rd enrollment must compact the expired ones before persisting.
			s, err := Open(dir, rep.NamespaceID, WithMaxSnapshotBytes(2400))
			if err != nil {
				t.Fatal(err)
			}
			const maxAge = 24 * time.Hour
			now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
			clock := func() time.Time {
				now = now.Add(time.Second)
				return now
			}
			var allocated []string
			for range 20 {
				p := testReserveParams("client-a")
				p.MaxIdentityAge = maxAge
				res, err := reserveSlug(s, p, "work", clock)
				if errors.Is(err, ErrSnapshotTooLarge) {
					break
				}
				if err != nil {
					t.Fatalf("seed Reserve: %v", err)
				}
				allocated = append(allocated, res.Name)
			}
			if len(allocated) == 0 {
				t.Fatal("expected at least one seed allocation")
			}

			// Advance past maxAge so the next Reserve triggers compaction + write.
			now = now.Add(maxAge + time.Hour)
			injectedErr := fmt.Errorf("injected %s failure during compaction", stage)
			switch stage {
			case "write":
				s.ops.writeAll = func(*os.File, []byte) error { return injectedErr }
			case "syncFile":
				s.ops.syncFile = func(*os.File) error { return injectedErr }
			case "rename":
				s.ops.rename = func(string, string) error { return injectedErr }
			case "syncDir":
				s.ops.syncDir = func(string) error { return injectedErr }
			case "removeFence":
				s.ops.removeFence = func(string) error { return injectedErr }
			}

			p := testReserveParams("client-a")
			p.MaxIdentityAge = maxAge
			if _, err := reserveSlug(s, p, "work", clock); !errors.Is(err, ErrFenced) {
				t.Fatalf("compacting Reserve on %s failure = %v, want ErrFenced", stage, err)
			}
			if !s.IsFenced() {
				t.Fatalf("store not fenced after %s failure", stage)
			}
			if _, ok := s.LookupEnrollment(allocated[0]); ok {
				t.Fatal("LookupEnrollment returned claims while fenced")
			}
			_ = s.Close()

			// Ordinary Open must refuse while fenced.
			if _, err := Open(dir, rep.NamespaceID, WithMaxSnapshotBytes(2400)); !errors.Is(err, ErrFenced) {
				t.Fatalf("Open after crash during compaction = %v, want ErrFenced", err)
			}

			// Verify validates canonical format & accounting invariant on disk.
			ver, err := Verify(dir)
			if err != nil {
				t.Fatalf("Verify after crash during compaction: %v", err)
			}
			if !ver.Fenced {
				t.Fatal("Verify did not report Fenced=true")
			}

			// Recover via checkpoint and verify subsequent allocation succeeds without reusing names.
			sRec, err := OpenRecovered(dir, Checkpoint{
				NamespaceID: ver.NamespaceID,
				Revision:    ver.Revision,
				HasRevision: true,
				SHA256:      ver.SHA256,
			}, WithMaxSnapshotBytes(2400))
			if err != nil {
				t.Fatalf("OpenRecovered after compaction crash: %v", err)
			}
			defer sRec.Close()

			pAfter := testReserveParams("client-a")
			pAfter.MaxIdentityAge = maxAge
			resAfter, err := reserveSlug(sRec, pAfter, "work", clock)
			if err != nil {
				t.Fatalf("Reserve after recovery: %v", err)
			}
			for _, old := range allocated {
				if resAfter.Name == old {
					t.Fatalf("reused pre-crash name %q after recovery", old)
				}
			}
		})
	}
}

func TestReserveRefusesDigitSuffixedSlugAndPreservesCounters(t *testing.T) {
	dir, rep := initTestDir(t)
	s, err := Open(dir, rep.NamespaceID)
	if err != nil {
		t.Fatal(err)
	}

	nowNs := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC).UnixNano()
	clock := func() time.Time {
		nowNs += int64(time.Second)
		return time.Unix(0, nowNs).UTC()
	}

	// Digit-suffixed slugs are refused with ErrInvalidSlug without mutating state.
	for _, bad := range []string{"topic-0", "topic-1", "topic-2", "topic-00000000", "a-b-99"} {
		if _, err := reserveSlug(s, testReserveParams("client-a"), bad, clock); !errors.Is(err, agentpki.ErrInvalidSlug) {
			t.Fatalf("Reserve(%q) = %v, want agentpki.ErrInvalidSlug", bad, err)
		}
	}
	if got := s.Inspect(); got.Revision != 0 || got.SlugCount != 0 || got.EnrollmentCount != 0 {
		t.Fatalf("rejected slugs mutated store: %+v", got)
	}

	// First enrollment gets bare slug; second gets -2; restart and compaction never reuse numbers.
	r1, err := reserveSlug(s, testReserveParams("client-a"), "topic", clock)
	if err != nil || r1.Name != "topic" {
		t.Fatalf("1st Reserve = (%+v, %v), want topic", r1, err)
	}
	r2, err := reserveSlug(s, testReserveParams("client-a"), "topic", clock)
	if err != nil || r2.Name != "topic-2" {
		t.Fatalf("2nd Reserve = (%+v, %v), want topic-2", r2, err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	// Restart preserves counter.
	s2, err := Open(dir, rep.NamespaceID)
	if err != nil {
		t.Fatal(err)
	}
	// Advance past maxPossibleIdentityAge (365d) so earlier enrollments compact away.
	nowNs += int64(366 * 24 * time.Hour)
	p3 := testReserveParams("client-a")
	p3.MaxIdentityAge = 30 * 24 * time.Hour
	r3, err := reserveSlug(s2, p3, "topic", clock)
	if err != nil || r3.Name != "topic-3" {
		t.Fatalf("3rd Reserve after restart+compaction = (%+v, %v), want topic-3", r3, err)
	}
	if _, ok := s2.LookupEnrollment("topic"); ok {
		t.Fatal("expected expired first enrollment to be compacted")
	}
	if _, ok := s2.LookupEnrollment("topic-2"); ok {
		t.Fatal("expected expired second enrollment to be compacted")
	}
	if err := s2.Close(); err != nil {
		t.Fatal(err)
	}

	ts := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC).UnixNano()
	mkRec := func(nonceChar, spkiChar string) EnrollmentRecord {
		return EnrollmentRecord{
			Client:             "client-a",
			EnrolledAtUnixNano: ts,
			NonceHex:           strings.Repeat(nonceChar, 32),
			LeafSPKI:           "sha256:" + strings.Repeat(spkiChar, 64),
			IssuerSPKI:         "sha256:" + strings.Repeat("c", 64),
		}
	}

	// High-counter foo-10000000 is valid when counter == 10,000,000 (seq 9,999,999).
	curDir, curRep := initTestDir(t)
	curSnap := &Snapshot{
		Version:              SnapshotVersion,
		NamespaceID:          curRep.NamespaceID,
		Revision:             10_000_000,
		CompactedEnrollments: 9_999_999,
		Slugs:                map[string]uint32{"foo": 10_000_000},
		Clients: map[string]ClientRecord{
			"client-a": {IntroducedSlugs: 1, HasWatermark: true, WatermarkUnixNano: ts},
		},
		Enrollments: map[string]EnrollmentRecord{"foo-10000000": mkRec("a", "1")},
	}
	curRaw, _, err := encodeSnapshot(curSnap, DefaultMaxSnapshotBytes)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(curDir, SnapshotFilename), curRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(curDir); err != nil {
		t.Fatalf("Verify foo-10000000 at counter 10,000,000: %v", err)
	}

	// Invalid slugs, invalid names (including leading-zero suffixes), and out-of-bounds
	// counters are rejected on load.
	for _, tc := range []struct {
		name    string
		slug    string
		counter uint32
		enrName string
	}{
		{"digit-suffixed slug", "task-a-0", 1, "task-a-0"},
		{"leading-zero suffix", "workspace", 1, "workspace-00000000"},
		{"seq equals counter", "foo", 9_999_999, "foo-10000000"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			badDir, badRep := initTestDir(t)
			badSnap := &Snapshot{
				Version:              SnapshotVersion,
				NamespaceID:          badRep.NamespaceID,
				Revision:             uint64(tc.counter),
				CompactedEnrollments: uint64(tc.counter) - 1,
				Slugs:                map[string]uint32{tc.slug: tc.counter},
				Clients: map[string]ClientRecord{
					"client-a": {IntroducedSlugs: 1, HasWatermark: true, WatermarkUnixNano: ts},
				},
				Enrollments: map[string]EnrollmentRecord{tc.enrName: mkRec("a", "1")},
			}
			badRaw, _, err := encodeSnapshot(badSnap, DefaultMaxSnapshotBytes)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(badDir, SnapshotFilename), badRaw, 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := Verify(badDir); err == nil {
				t.Fatalf("Verify(%s) succeeded, want rejection", tc.name)
			}
			if st, err := Open(badDir, badRep.NamespaceID); err == nil {
				_ = st.Close()
				t.Fatalf("Open(%s) succeeded, want rejection", tc.name)
			}
		})
	}
}

func TestNilNamePickerKeepsTheDefault(t *testing.T) {
	dir, rep := initTestDir(t)
	s, err := Open(dir, rep.NamespaceID, WithNamePicker(nil))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	clock := func() time.Time { return time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC) }
	res, err := s.Reserve(testReserveParams("client-a"), clock)
	if err != nil {
		t.Fatalf("Reserve with WithNamePicker(nil): %v", err)
	}
	if _, _, err := agentpki.ValidateName(res.Name); err != nil {
		t.Fatalf("name %q: %v", res.Name, err)
	}
}

func TestDeleteTreePersistsAndIsolatesSiblings(t *testing.T) {
	dir, rep := initTestDir(t)
	store, err := Open(dir, rep.NamespaceID)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if store != nil {
			store.Close()
		}
	}()
	now := time.Now()
	reserve := func(client, parent string) (Reservation, error) {
		p := testReserveParams(client)
		p.Parent = parent
		now = now.Add(time.Second)
		return store.Reserve(p, func() time.Time { return now })
	}
	child := func(parent string) string {
		res, err := reserve("t3", parent)
		if err != nil {
			t.Fatal(err)
		}
		return res.Name
	}
	parent := child("")
	boat := child(parent)
	sibling := child(parent)
	worker := child(boat)
	leaf := child(worker)
	if _, err := reserve("hermes", boat); !errors.Is(err, ErrUnknownRecord) {
		t.Fatalf("cross-client parent: %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store, err = Open(dir, rep.NamespaceID)
	if err != nil {
		t.Fatal(err)
	}
	if store.Parent(worker) != boat {
		t.Fatal("lost parent on restart")
	}
	deleted, err := store.DeleteTree(boat)
	if err != nil || len(deleted) != 3 || !deleted[worker] || !deleted[boat] || !deleted[leaf] {
		t.Fatalf("deleted=%v err=%v", deleted, err)
	}
	if _, err := reserve("t3", worker); !errors.Is(err, ErrUnknownRecord) {
		t.Fatalf("deleted parent: %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store, err = Open(dir, rep.NamespaceID)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{parent, boat, sibling, worker, leaf} {
		if _, ok := store.LookupEnrollment(id); ok == deleted[id] {
			t.Errorf("unexpected enrollment state %s: %v", id, ok)
		}
	}
}
