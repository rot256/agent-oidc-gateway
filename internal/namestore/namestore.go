// Package namestore implements the durable, atomic namespace store for agent
// enrollment names, durable enrollment records (client, enrolled_at, nonce,
// leaf SPKI, issuer SPKI), watermarks, cutoffs, client removals, write-ahead
// uncertain-I/O fencing, and checkpoint-gated restore recovery.
//
// The store chooses every name itself (see Reserve): agents never propose
// one. A name is a slug from the name picker (by default an adjective-noun
// pair from package agentname) with a sequence suffix when the slug was
// already used. Slug counters only grow, so a name is never handed out twice,
// not even after its enrollment record is compacted.
//
// Ordinary Open is for uninterrupted local storage only and cannot detect an
// out-of-band storage rollback. Restoring a volume or clearing a dirty/fenced
// state requires OpenRecovered (or RecoverWithCheckpoint on an already-held
// handle) with an independent out-of-band final checkpoint (namespace ID,
// revision, and SHA-256) and operator confirmation that the writer remained
// stopped after that checkpoint.
package namestore

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/agentname"
	"github.com/rot256/agent-oidc-gateway/internal/agentpki"
)

const (
	// SnapshotVersion is the on-disk schema version.
	SnapshotVersion = 1
	// SnapshotFilename is the canonical snapshot file inside name_state_dir.
	SnapshotFilename = "snapshot.json"
	// LockFilename is the process-lifetime flock file inside name_state_dir.
	LockFilename = "lock"
	// FencedFilename is the write-ahead dirty/fenced marker written and fsynced
	// BEFORE mutating snapshot.json and cleared ONLY after snapshot.json and
	// its directory entry are durably synced.
	FencedFilename = "fenced"
	// NamespaceIDPrefix is the required prefix for generated namespace IDs.
	NamespaceIDPrefix = "ns_"

	// DefaultMaxGlobalSlugs caps distinct slugs across a namespace. Once it
	// is reached, new names reuse a known slug with the next suffix.
	DefaultMaxGlobalSlugs = 65536
	// DefaultMaxSnapshotBytes bounds snapshot.json reads and writes (16 MiB).
	DefaultMaxSnapshotBytes = 16 << 20
	// DefaultCompactThreshold is the enrollment count above which Reserve
	// proactively compacts records past MaxIdentityAge to keep snapshot size
	// and write latency bounded during steady-state operation.
	DefaultCompactThreshold = 1024
	// maxPossibleIdentityAge matches config.MaxGrantDuration (365d), the hard
	// upper bound on agent_identity.max_identity_age. Records older than this
	// can never authenticate again under any valid configuration.
	maxPossibleIdentityAge = 365 * 24 * time.Hour
	// freshNameAttempts is how many picked slugs Reserve tries before it
	// settles for a used one with a suffix. With half of the agentname pairs
	// used, all attempts collide with probability 2^-16.
	freshNameAttempts = 16
)

var (
	ErrFenced              = errors.New("namestore: writer is fenced after uncertain I/O; operator checkpoint verification required")
	ErrWriteRefused        = errors.New("namestore: write refused before snapshot mutation")
	ErrClosed              = errors.New("namestore: store is closed")
	ErrLockedByOther       = errors.New("namestore: state directory is locked by another writer")
	ErrNamespaceMismatch   = errors.New("namestore: namespace_id does not match snapshot")
	ErrCheckpointMismatch  = errors.New("namestore: snapshot does not match expected checkpoint")
	ErrClockOutOfRange     = errors.New("namestore: clock sample is outside representable UTC nanosecond range")
	ErrClockNotAdvanced    = errors.New("namestore: clock has not advanced past durable watermark")
	ErrCutoffActive        = errors.New("namestore: clock has not advanced past client cutoff")
	ErrClientRemoved       = errors.New("namestore: client is marked removed")
	ErrCutoffDecrease      = errors.New("namestore: client cutoff cannot decrease or be cleared")
	ErrStaleCutoff         = errors.New("namestore: cutoff must be at least the client durable watermark")
	ErrReaddCutoff         = errors.New("namestore: re-adding a removed client requires a fresh cutoff beyond prior cutoff and watermark")
	ErrClientEnrollmentCap = errors.New("namestore: client active enrollment quota exceeded")
	ErrNamesExhausted      = errors.New("namestore: no name left to allocate")
	ErrSnapshotTooLarge    = errors.New("namestore: encoded snapshot exceeds maximum size")
)

// ClientRecord holds the durable per-client quota, watermark, cutoff, and
// removal state committed atomically in snapshot.json. The original fields are always
// emitted explicitly (no omitempty) so canonical round-trip validation detects
// missing, null, or case-mismatched fields while preserving Unix epoch zero.
type ClientRecord struct {
	Blocked           bool  `json:"blocked,omitempty"`
	IntroducedSlugs   int   `json:"introduced_slugs"`
	HasWatermark      bool  `json:"has_watermark"`
	WatermarkUnixNano int64 `json:"watermark_unix_nano"`
	HasCutoff         bool  `json:"has_cutoff"`
	CutoffUnixNano    int64 `json:"cutoff_unix_nano"`
	Removed           bool  `json:"removed"`
}

// EnrollmentRecord holds the identity and current key binding for an
// allocated name (replacing any custom private X.509 certificate extension).
// Expiry, cutoff, and removal policy are evaluated at request time against the
// active runtime configuration.
type EnrollmentRecord struct {
	Parent             string `json:"parent,omitempty"`
	PrincipalID        string `json:"principal_id,omitempty"`
	PendingSPKI        string `json:"pending_spki,omitempty"`
	DisplayName        string `json:"display_name,omitempty"`
	Client             string `json:"client"`
	EnrolledAtUnixNano int64  `json:"enrolled_at_unix_nano"`
	NonceHex           string `json:"nonce_hex"`
	LeafSPKI           string `json:"leaf_spki"`
	IssuerSPKI         string `json:"issuer_spki"`
}

// Snapshot is the on-disk versioned namespace state.
type Snapshot struct {
	Version              int                         `json:"version"`
	NamespaceID          string                      `json:"namespace_id"`
	Revision             uint64                      `json:"revision"`
	CompactedEnrollments uint64                      `json:"compacted_enrollments,omitempty"`
	Slugs                map[string]uint32           `json:"slugs"`
	Clients              map[string]ClientRecord     `json:"clients"`
	Enrollments          map[string]EnrollmentRecord `json:"enrollments"`
}

func (s *Snapshot) clone() *Snapshot {
	out := &Snapshot{
		Version:              s.Version,
		NamespaceID:          s.NamespaceID,
		Revision:             s.Revision,
		CompactedEnrollments: s.CompactedEnrollments,
		Slugs:                make(map[string]uint32, len(s.Slugs)),
		Clients:              make(map[string]ClientRecord, len(s.Clients)),
		Enrollments:          make(map[string]EnrollmentRecord, len(s.Enrollments)),
	}
	maps.Copy(out.Slugs, s.Slugs)
	maps.Copy(out.Clients, s.Clients)
	maps.Copy(out.Enrollments, s.Enrollments)
	return out
}

// Checkpoint identifies a verified final snapshot out of band. All three fields
// are required to prove restore freshness.
type Checkpoint struct {
	NamespaceID string
	Revision    uint64
	HasRevision bool
	SHA256      string
}

// VerificationReport describes a strictly validated snapshot on disk.
type VerificationReport struct {
	NamespaceID          string
	Revision             uint64
	SHA256               string
	SlugCount            int
	EnrollmentCount      int
	CompactedEnrollments uint64
	SnapshotBytes        int
	MaxSnapshotBytes     int
	Fenced               bool
	Clients              map[string]ClientRecord
}

// ReserveParams specifies the identity metadata committed atomically with a
// name and timestamp reservation before signing.
type ReserveParams struct {
	Parent         string // Authenticated parent enrollment name, empty for a client enrollment.
	Client         string
	LeafSPKI       string
	IssuerSPKI     string
	Nonce          [16]byte
	MaxIdentityAge time.Duration // optional; when > 0, expired/cut-off/removed records are compacted
}

// Reservation is the result of a durable atomic name and identity reservation.
type Reservation struct {
	Name               string
	Slug               string
	Seq                uint32
	EnrolledAtUnixNano int64
	Revision           uint64
}

// ClientCutoffSpec describes a configured client's cutoff for CommitConfigState.
type ClientCutoffSpec struct {
	HasCutoff      bool
	CutoffUnixNano int64
}

// IsValidUnixNano reports whether t can be losslessly represented as signed
// UTC Unix nanoseconds (without int64 overflow/wraparound).
func IsValidUnixNano(t time.Time) bool {
	u := t.UTC()
	return time.Unix(0, u.UnixNano()).UTC().Equal(u)
}

// ValidateNamespaceID checks the strict "ns_<32 lowercase hex>" grammar.
func ValidateNamespaceID(id string) error {
	if !strings.HasPrefix(id, NamespaceIDPrefix) {
		return fmt.Errorf("namestore: namespace_id must start with %q", NamespaceIDPrefix)
	}
	hexPart := strings.TrimPrefix(id, NamespaceIDPrefix)
	if len(hexPart) != 32 {
		return fmt.Errorf("namestore: namespace_id must have 32 hex characters (got %d)", len(hexPart))
	}
	for i := 0; i < len(hexPart); i++ {
		c := hexPart[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return errors.New("namestore: namespace_id must contain lowercase hex only")
		}
	}
	return nil
}

func generateNamespaceID() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("namestore: generate namespace ID: %w", err)
	}
	return NamespaceIDPrefix + hex.EncodeToString(raw[:]), nil
}

func validateClientName(name string) error {
	if !agentpki.ValidClientName(name) {
		return fmt.Errorf("namestore: invalid client name %q", name)
	}
	return nil
}

// fsOps abstracts low-level persistence steps so crash/uncertain-I/O tests can
// deterministically inject failures at write-ahead fence, write, file fsync,
// rename, dir fsync, fence unlink, or post-unlink dir fsync.
type fsOps struct {
	writeFence      func(dir string) error
	createTemp      func(dir string) (string, *os.File, error)
	writeAll        func(f *os.File, data []byte) error
	syncFile        func(f *os.File) error
	closeFile       func(f *os.File) error
	rename          func(oldPath, newPath string) error
	syncDir         func(dir string) error
	removeFence     func(dir string) error
	syncAfterUnlink func(dir string) error
}

func defaultFSOps() fsOps {
	return fsOps{
		writeFence: writeDirtyFenceMarker,
		createTemp: func(dir string) (string, *os.File, error) {
			var suffix [8]byte
			if _, err := rand.Read(suffix[:]); err != nil {
				return "", nil, err
			}
			tmpPath := filepath.Join(dir, ".snapshot.tmp."+hex.EncodeToString(suffix[:]))
			f, err := os.OpenFile(tmpPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
			if err != nil {
				return "", nil, err
			}
			return tmpPath, f, nil
		},
		writeAll: func(f *os.File, data []byte) error {
			n, err := f.Write(data)
			if err != nil {
				return err
			}
			if n != len(data) {
				return io.ErrShortWrite
			}
			return nil
		},
		syncFile:        func(f *os.File) error { return f.Sync() },
		closeFile:       func(f *os.File) error { return f.Close() },
		rename:          os.Rename,
		syncDir:         syncDirectory,
		removeFence:     removeFencedMarker,
		syncAfterUnlink: syncDirectory,
	}
}

func syncDirectory(dir string) error {
	fd, err := syscall.Open(dir, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	syncErr := syscall.Fsync(fd)
	closeErr := syscall.Close(fd)
	if syncErr != nil {
		return syncErr
	}
	return closeErr
}

// Option configures Store behavior (primarily for testing quotas and size limits).
type Option func(*Store)

// WithNamePicker replaces the source of candidate slugs (agentname.Random by
// default). Reserve validates every candidate as a slug.
func WithNamePicker(pick func() (string, error)) Option {
	return func(s *Store) {
		if pick != nil {
			s.pickName = pick
		}
	}
}

// Store owns the process-lifetime lock and allocator mutex for one namespace.
type Store struct {
	dir              string
	lockFile         *os.File
	maxGlobalSlugs   int
	maxSnapshotBytes int
	ops              fsOps
	pickName         func() (string, error)

	readSnapshot atomic.Pointer[Snapshot]
	fenced       atomic.Bool // wait-free latch

	mu            sync.Mutex
	snap          *Snapshot
	sha256        string
	snapshotBytes int
	fenceErr      error
	closed        bool
}

func validateStateDir(dir string) error {
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return fmt.Errorf("namestore: state dir must be a clean absolute path (got %q)", dir)
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("namestore: stat state dir: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return errors.New("namestore: state dir must not be a symlink")
	}
	if !info.IsDir() {
		return errors.New("namestore: state path is not a directory")
	}
	if info.Mode().Perm() != 0o700 {
		return fmt.Errorf("namestore: state dir permissions must be 0700 (got %04o)", info.Mode().Perm())
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		if int(st.Uid) != os.Geteuid() {
			return fmt.Errorf("namestore: state dir uid %d does not match process euid %d", st.Uid, os.Geteuid())
		}
	}
	return nil
}

func validateFileInfo0600(name string, info os.FileInfo) error {
	if !info.Mode().IsRegular() {
		return fmt.Errorf("namestore: %s must be a regular file", name)
	}
	if info.Mode().Perm() != 0o600 {
		return fmt.Errorf("namestore: %s permissions must be 0600 (got %04o)", name, info.Mode().Perm())
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		if int(st.Uid) != os.Geteuid() {
			return fmt.Errorf("namestore: %s uid %d does not match process euid %d", name, st.Uid, os.Geteuid())
		}
	}
	return nil
}

func acquireExclusiveLock(dir string, createExclusive bool) (*os.File, error) {
	lockPath := filepath.Join(dir, LockFilename)
	flags := os.O_RDWR | syscall.O_NOFOLLOW | syscall.O_CLOEXEC
	if createExclusive {
		flags |= os.O_CREATE | os.O_EXCL
	}
	f, err := os.OpenFile(lockPath, flags, 0o600)
	if err != nil {
		return nil, fmt.Errorf("namestore: open lock file: %w", err)
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("namestore: stat lock file: %w", err)
	}
	if err := validateFileInfo0600(LockFilename, info); err != nil {
		_ = f.Close()
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return nil, ErrLockedByOther
		}
		return nil, fmt.Errorf("namestore: acquire flock: %w", err)
	}
	return f, nil
}

func hasFencedMarker(dir string) (bool, error) {
	_, err := os.Lstat(filepath.Join(dir, FencedFilename))
	if err == nil {
		return true, nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return false, fmt.Errorf("namestore: stat fenced marker: %w", err)
}

// writeDirtyFenceMarker durably creates, writes, and fsyncs <dir>/fenced and
// its directory entry BEFORE snapshot mutation begins. If creating the marker
// fails before the file exists on disk (e.g. read-only directory), it returns
// ErrWriteRefused so callers can distinguish a definite pre-mutation refusal
// from an uncertain commit (ErrFenced) whose marker persists across restart.
func writeDirtyFenceMarker(dir string) error {
	markerPath := filepath.Join(dir, FencedFilename)
	f, err := os.OpenFile(markerPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("%w: dirty fence marker already present", ErrFenced)
		}
		return fmt.Errorf("%w: create dirty fence marker: %v", ErrWriteRefused, err)
	}
	if _, err := io.WriteString(f, "dirty\n"); err != nil {
		_ = f.Close()
		return fmt.Errorf("write dirty fence marker: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("fsync dirty fence marker: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close dirty fence marker: %w", err)
	}
	if err := syncDirectory(dir); err != nil {
		return fmt.Errorf("fsync state directory for fence marker: %w", err)
	}
	return nil
}

func removeFencedMarker(dir string) error {
	markerPath := filepath.Join(dir, FencedFilename)
	if err := os.Remove(markerPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("namestore: remove fenced marker: %w", err)
	}
	return nil
}

func clearFencedMarker(dir string) error {
	if err := removeFencedMarker(dir); err != nil {
		return err
	}
	return syncDirectory(dir)
}

// worstCaseCutoffSnapshotBytes returns the encoded size of snap after
// expanding every client record and revision to its maximum possible JSON
// length for future cutoff/removal/watermark updates, ensuring routine client
// registration can never consume the space needed for an emergency cutoff.
func worstCaseCutoffSnapshotBytes(snap *Snapshot) (int, error) {
	worst := &Snapshot{
		Version:              snap.Version,
		NamespaceID:          snap.NamespaceID,
		Revision:             math.MaxUint64,
		CompactedEnrollments: math.MaxUint64,
		Slugs:                snap.Slugs,
		Clients:              make(map[string]ClientRecord, len(snap.Clients)),
		Enrollments:          snap.Enrollments,
	}
	for name := range snap.Clients {
		// "false" (5 bytes) is strictly longer than "true" (4 bytes), and
		// math.MinInt64 ("-9223372036854775808", 20 bytes) is the longest
		// possible int64 JSON representation.
		worst.Clients[name] = ClientRecord{
			Blocked:           true,
			IntroducedSlugs:   DefaultMaxGlobalSlugs,
			HasWatermark:      false,
			WatermarkUnixNano: math.MinInt64,
			HasCutoff:         false,
			CutoffUnixNano:    math.MinInt64,
			Removed:           false,
		}
	}
	data, err := json.MarshalIndent(worst, "", "  ")
	if err != nil {
		return 0, fmt.Errorf("namestore: estimate worst-case snapshot size: %w", err)
	}
	return len(data) + 1, nil
}

func encodeSnapshot(snap *Snapshot, maxBytes int) ([]byte, string, error) {
	data, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return nil, "", fmt.Errorf("namestore: encode snapshot: %w", err)
	}
	data = append(data, '\n')
	if len(data) > maxBytes {
		return nil, "", fmt.Errorf("%w: %d > %d bytes", ErrSnapshotTooLarge, len(data), maxBytes)
	}
	sum := sha256.Sum256(data)
	return data, "sha256:" + hex.EncodeToString(sum[:]), nil
}

// parseAndValidateSnapshot strictly validates raw against the canonical writer
// representation (exact byte round-trip after decoding with DisallowUnknownFields)
// and enforces all semantic invariants. Byte-for-byte round-trip automatically
// rejects duplicate keys, case-insensitive field matches, missing/null nested
// numeric or map fields, and trailing data while preserving Unix epoch zero.
func parseAndValidateSnapshot(raw []byte, maxGlobalSlugs, maxSnapshotBytes int) (*Snapshot, string, error) {
	if len(raw) == 0 {
		return nil, "", errors.New("namestore: snapshot is empty")
	}
	if len(raw) > maxSnapshotBytes {
		return nil, "", fmt.Errorf("%w: %d > %d bytes", ErrSnapshotTooLarge, len(raw), maxSnapshotBytes)
	}

	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var snap Snapshot
	if err := dec.Decode(&snap); err != nil {
		return nil, "", fmt.Errorf("namestore: decode snapshot: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil, "", errors.New("namestore: trailing data in snapshot")
	}
	if snap.Slugs == nil || snap.Clients == nil || snap.Enrollments == nil {
		return nil, "", errors.New("namestore: snapshot missing or null required map")
	}

	// Exact round-trip against canonical writer output catches duplicate keys,
	// wrong-case field names, omitted/null nested fields, and non-canonical JSON.
	canonical, digest, err := encodeSnapshot(&snap, maxSnapshotBytes)
	if err != nil {
		return nil, "", err
	}
	if !bytes.Equal(canonical, raw) {
		return nil, "", errors.New("namestore: snapshot is not in canonical format (missing, duplicate, null, or non-canonical fields)")
	}

	if snap.Version != SnapshotVersion {
		return nil, "", fmt.Errorf("namestore: unsupported snapshot version %d", snap.Version)
	}
	if err := ValidateNamespaceID(snap.NamespaceID); err != nil {
		return nil, "", err
	}
	if snap.Revision == 0 && (snap.CompactedEnrollments != 0 || len(snap.Slugs) != 0 || len(snap.Clients) != 0 || len(snap.Enrollments) != 0) {
		return nil, "", errors.New("namestore: revision 0 snapshot must be empty")
	}
	if snap.Revision > 0 && len(snap.Clients) == 0 {
		return nil, "", errors.New("namestore: positive revision snapshot must contain client state")
	}
	if len(snap.Slugs) > maxGlobalSlugs {
		return nil, "", fmt.Errorf("namestore: snapshot slug count %d exceeds cap %d", len(snap.Slugs), maxGlobalSlugs)
	}
	var allocatedTotal uint64
	for slug, next := range snap.Slugs {
		if err := agentpki.ValidateSlug(slug); err != nil {
			return nil, "", fmt.Errorf("namestore: invalid slug in snapshot: %w", err)
		}
		if next == 0 || next > agentpki.MaxNameSeq+1 {
			return nil, "", fmt.Errorf("namestore: invalid counter %d for slug %q", next, slug)
		}
		if allocatedTotal > math.MaxUint64-uint64(next) {
			return nil, "", errors.New("namestore: total allocated counter sum overflow")
		}
		allocatedTotal += uint64(next)
	}
	if allocatedTotal > snap.Revision {
		return nil, "", fmt.Errorf("namestore: total allocated names (%d) exceeds snapshot revision (%d)", allocatedTotal, snap.Revision)
	}

	introducedTotal := 0
	for client, rec := range snap.Clients {
		if err := validateClientName(client); err != nil {
			return nil, "", err
		}
		if rec.IntroducedSlugs < 0 || rec.IntroducedSlugs > maxGlobalSlugs {
			return nil, "", fmt.Errorf("namestore: client %q introduced_slugs %d out of range", client, rec.IntroducedSlugs)
		}
		if rec.IntroducedSlugs > 0 && !rec.HasWatermark {
			return nil, "", fmt.Errorf("namestore: client %q has introduced_slugs %d without watermark", client, rec.IntroducedSlugs)
		}
		if !rec.HasWatermark && rec.WatermarkUnixNano != 0 {
			return nil, "", fmt.Errorf("namestore: client %q has watermark value without has_watermark", client)
		}
		if !rec.HasCutoff && rec.CutoffUnixNano != 0 {
			return nil, "", fmt.Errorf("namestore: client %q has cutoff value without has_cutoff", client)
		}
		introducedTotal += rec.IntroducedSlugs
	}
	if introducedTotal != len(snap.Slugs) {
		return nil, "", fmt.Errorf("namestore: sum of client introduced_slugs (%d) does not equal slug count (%d)", introducedTotal, len(snap.Slugs))
	}

	activeEnrollments := uint64(len(snap.Enrollments))
	if snap.CompactedEnrollments > math.MaxUint64-activeEnrollments || activeEnrollments+snap.CompactedEnrollments != allocatedTotal {
		return nil, "", fmt.Errorf("namestore: enrollment record count (%d active + %d compacted) does not equal total allocated names (%d)", len(snap.Enrollments), snap.CompactedEnrollments, allocatedTotal)
	}

	for name, enr := range snap.Enrollments {
		if snap.Clients[enr.Client].Blocked {
			return nil, "", ErrClientRemoved
		}
		if enr.Parent != "" {
			// A compacted parent still has an allocated, non-reusable name.
			slug, seq, err := agentpki.ValidateName(enr.Parent)
			if err != nil || seq >= snap.Slugs[slug] {
				return nil, "", ErrUnknownRecord
			}
			if parent, ok := snap.Enrollments[enr.Parent]; ok && (parent.Client != enr.Client || parent.IssuerSPKI != enr.IssuerSPKI || parent.EnrolledAtUnixNano >= enr.EnrolledAtUnixNano) {
				return nil, "", ErrUnknownRecord
			}
		}
		if !validLabel(enr.DisplayName) {
			return nil, "", ErrInvalidLabel
		}
		slug, seq, err := agentpki.ValidateName(name)
		if err != nil {
			return nil, "", fmt.Errorf("namestore: invalid enrollment name %q: %w", name, err)
		}
		next, ok := snap.Slugs[slug]
		if !ok || seq >= next {
			return nil, "", fmt.Errorf("namestore: enrollment %q exceeds allocated counter for slug %q", name, slug)
		}
		cRec, ok := snap.Clients[enr.Client]
		if !ok {
			return nil, "", fmt.Errorf("namestore: enrollment %q references unknown client %q", name, enr.Client)
		}
		if !cRec.HasWatermark || enr.EnrolledAtUnixNano > cRec.WatermarkUnixNano {
			return nil, "", fmt.Errorf("namestore: enrollment %q timestamp inconsistent with client %q watermark", name, enr.Client)
		}
		if _, err := agentpki.ParseNonceHex(enr.NonceHex); err != nil {
			return nil, "", fmt.Errorf("namestore: enrollment %q invalid nonce: %w", name, err)
		}
		if enr.PrincipalID != "" {
			if _, err := agentpki.ValidateSPKIDigest(enr.PrincipalID); err != nil {
				return nil, "", err
			}
		}
		if enr.PendingSPKI != "" {
			if _, err := agentpki.ValidateSPKIDigest(enr.PendingSPKI); err != nil {
				return nil, "", err
			}
			if enr.PrincipalID == "" || enr.PendingSPKI == enr.LeafSPKI {
				return nil, "", errors.New("invalid pending key")
			}
		}
		if _, err := agentpki.ValidateSPKIDigest(enr.LeafSPKI); err != nil {
			return nil, "", fmt.Errorf("namestore: enrollment %q invalid leaf_spki: %w", name, err)
		}
		if _, err := agentpki.ValidateSPKIDigest(enr.IssuerSPKI); err != nil {
			return nil, "", fmt.Errorf("namestore: enrollment %q invalid issuer_spki: %w", name, err)
		}
	}

	return &snap, digest, nil
}

func readSnapshotFile(dir string, maxBytes int) ([]byte, error) {
	snapPath := filepath.Join(dir, SnapshotFilename)
	f, err := os.OpenFile(snapPath, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("namestore: open snapshot: %w", err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("namestore: stat snapshot: %w", err)
	}
	if err := validateFileInfo0600(SnapshotFilename, info); err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(f, int64(maxBytes)+1))
	if err != nil {
		return nil, fmt.Errorf("namestore: read snapshot: %w", err)
	}
	if len(data) > maxBytes {
		return nil, fmt.Errorf("%w: exceeds %d bytes", ErrSnapshotTooLarge, maxBytes)
	}
	return data, nil
}

func writeSnapshotAtomic(dir string, ops fsOps, data []byte) error {
	tmpPath, f, err := ops.createTemp(dir)
	if err != nil {
		return fmt.Errorf("create temp snapshot: %w", err)
	}
	cleanupTmp := func() {
		if tmpPath != "" {
			_ = os.Remove(tmpPath)
		}
	}
	if err := ops.writeAll(f, data); err != nil {
		_ = ops.closeFile(f)
		cleanupTmp()
		return fmt.Errorf("write temp snapshot: %w", err)
	}
	if err := ops.syncFile(f); err != nil {
		_ = ops.closeFile(f)
		cleanupTmp()
		return fmt.Errorf("fsync temp snapshot: %w", err)
	}
	if err := ops.closeFile(f); err != nil {
		cleanupTmp()
		return fmt.Errorf("close temp snapshot: %w", err)
	}
	snapPath := filepath.Join(dir, SnapshotFilename)
	if err := ops.rename(tmpPath, snapPath); err != nil {
		cleanupTmp()
		return fmt.Errorf("rename snapshot: %w", err)
	}
	tmpPath = ""
	if err := ops.syncDir(dir); err != nil {
		return fmt.Errorf("fsync state directory: %w", err)
	}
	return nil
}

// Init creates a brand-new offline durable namespace in dir (mode 0700) with a
// random namespace ID, exclusively created 0600 lock file, and revision 0
// snapshot (mode 0600). Refuses any non-empty existing directory BEFORE
// creating a lock file so a failed Init can never recreate a missing lock inode
// for an existing namespace. If Init creates dir, it fsyncs the parent dir.
func Init(dir string) (VerificationReport, error) {
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return VerificationReport{}, fmt.Errorf("namestore: state dir must be a clean absolute path (got %q)", dir)
	}
	createdDir := false
	if _, err := os.Lstat(dir); errors.Is(err, os.ErrNotExist) {
		if err := os.Mkdir(dir, 0o700); err != nil {
			return VerificationReport{}, fmt.Errorf("namestore: create state dir: %w", err)
		}
		if err := os.Chmod(dir, 0o700); err != nil {
			return VerificationReport{}, fmt.Errorf("namestore: chmod state dir: %w", err)
		}
		createdDir = true
	}
	if err := validateStateDir(dir); err != nil {
		return VerificationReport{}, err
	}

	// Refuse any non-empty directory BEFORE creating the lock file!
	entries, err := os.ReadDir(dir)
	if err != nil {
		return VerificationReport{}, fmt.Errorf("namestore: read state dir: %w", err)
	}
	if len(entries) != 0 {
		return VerificationReport{}, errors.New("namestore: state directory is not empty; refusing to initialize")
	}

	// O_CREATE|O_EXCL excludes concurrent initializers on an empty directory.
	lockFile, err := acquireExclusiveLock(dir, true)
	if err != nil {
		return VerificationReport{}, err
	}
	defer func() {
		_ = syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN)
		_ = lockFile.Close()
	}()

	nsID, err := generateNamespaceID()
	if err != nil {
		return VerificationReport{}, err
	}
	snap := &Snapshot{
		Version:     SnapshotVersion,
		NamespaceID: nsID,
		Revision:    0,
		Slugs:       map[string]uint32{},
		Clients:     map[string]ClientRecord{},
		Enrollments: map[string]EnrollmentRecord{},
	}
	data, digest, err := encodeSnapshot(snap, DefaultMaxSnapshotBytes)
	if err != nil {
		return VerificationReport{}, err
	}
	if err := writeSnapshotAtomic(dir, defaultFSOps(), data); err != nil {
		return VerificationReport{}, fmt.Errorf("namestore: write initial snapshot: %w", err)
	}
	if createdDir {
		if err := syncDirectory(filepath.Dir(dir)); err != nil {
			return VerificationReport{}, fmt.Errorf("namestore: fsync parent directory: %w", err)
		}
	}
	return VerificationReport{
		NamespaceID:          nsID,
		Revision:             0,
		SHA256:               digest,
		SlugCount:            0,
		EnrollmentCount:      0,
		CompactedEnrollments: 0,
		SnapshotBytes:        len(data),
		MaxSnapshotBytes:     DefaultMaxSnapshotBytes,
		Fenced:               false,
		Clients:              map[string]ClientRecord{},
	}, nil
}

// Verify strictly validates a quiesced namespace store on disk under the
// required initialized lock file and returns its namespace ID, revision,
// SHA-256 digest, fenced status, and per-client durable records.
func Verify(dir string) (VerificationReport, error) {
	if err := validateStateDir(dir); err != nil {
		return VerificationReport{}, err
	}
	lf, err := acquireExclusiveLock(dir, false)
	if err != nil {
		return VerificationReport{}, err
	}
	defer func() {
		_ = syscall.Flock(int(lf.Fd()), syscall.LOCK_UN)
		_ = lf.Close()
	}()

	fenced, err := hasFencedMarker(dir)
	if err != nil {
		return VerificationReport{}, err
	}
	raw, err := readSnapshotFile(dir, DefaultMaxSnapshotBytes)
	if err != nil {
		return VerificationReport{}, err
	}
	snap, digest, err := parseAndValidateSnapshot(raw, DefaultMaxGlobalSlugs, DefaultMaxSnapshotBytes)
	if err != nil {
		return VerificationReport{}, err
	}
	clientsCopy := make(map[string]ClientRecord, len(snap.Clients))
	maps.Copy(clientsCopy, snap.Clients)
	return VerificationReport{
		NamespaceID:          snap.NamespaceID,
		Revision:             snap.Revision,
		SHA256:               digest,
		SlugCount:            len(snap.Slugs),
		EnrollmentCount:      len(snap.Enrollments),
		CompactedEnrollments: snap.CompactedEnrollments,
		SnapshotBytes:        len(raw),
		MaxSnapshotBytes:     DefaultMaxSnapshotBytes,
		Fenced:               fenced,
		Clients:              clientsCopy,
	}, nil
}

// VerifyCheckpoint validates a quiesced snapshot AND enforces that all three
// independent checkpoint values (namespace ID, revision, SHA-256) are supplied
// and match exactly. Partial checks (e.g. namespace ID alone) are refused.
func VerifyCheckpoint(dir string, expect Checkpoint) (VerificationReport, error) {
	if err := validateCheckpointSpec(expect); err != nil {
		return VerificationReport{}, err
	}
	report, err := Verify(dir)
	if err != nil {
		return VerificationReport{}, err
	}
	if err := matchCheckpoint(report.NamespaceID, report.Revision, report.SHA256, expect); err != nil {
		return VerificationReport{}, err
	}
	return report, nil
}

func validateCheckpointSpec(cp Checkpoint) error {
	if err := ValidateNamespaceID(cp.NamespaceID); err != nil {
		return fmt.Errorf("%w: invalid expected namespace_id: %v", ErrCheckpointMismatch, err)
	}
	if !cp.HasRevision {
		return fmt.Errorf("%w: expected revision is required", ErrCheckpointMismatch)
	}
	if _, err := agentpki.ValidateSPKIDigest(cp.SHA256); err != nil {
		return fmt.Errorf("%w: expected sha256 must be sha256:<64 lowercase hex>", ErrCheckpointMismatch)
	}
	return nil
}

func matchCheckpoint(nsID string, rev uint64, digest string, expect Checkpoint) error {
	if nsID != expect.NamespaceID {
		return fmt.Errorf("%w: namespace_id %q != expected %q", ErrCheckpointMismatch, nsID, expect.NamespaceID)
	}
	if rev != expect.Revision {
		return fmt.Errorf("%w: revision %d != expected %d", ErrCheckpointMismatch, rev, expect.Revision)
	}
	if digest != expect.SHA256 {
		return fmt.Errorf("%w: sha256 %q != expected %q", ErrCheckpointMismatch, digest, expect.SHA256)
	}
	return nil
}

// Open opens an already-initialized uninterrupted durable namespace store,
// acquires the process-lifetime exclusive flock on the existing lock file,
// refuses if a persistent dirty/fenced marker is present, and validates the
// snapshot and expected namespace ID. Open never creates missing state and is
// NOT a restore recovery path; use OpenRecovered for volume restore or fence
// clearing.
func Open(dir, expectedNamespaceID string, opts ...Option) (*Store, error) {
	return openStore(dir, expectedNamespaceID, nil, opts...)
}

// OpenRecovered activates a restored or previously fenced namespace store
// under the writer's exclusive flock ONLY after proving all three independent
// final-checkpoint values (namespace ID, revision, SHA-256) against the
// snapshot on disk. On exact match, any persistent fenced marker is cleared
// under the retained flock before returning the writable Store.
func OpenRecovered(dir string, checkpoint Checkpoint, opts ...Option) (*Store, error) {
	if err := validateCheckpointSpec(checkpoint); err != nil {
		return nil, err
	}
	return openStore(dir, checkpoint.NamespaceID, &checkpoint, opts...)
}

func openStore(dir, expectedNamespaceID string, recoveryCP *Checkpoint, opts ...Option) (*Store, error) {
	if err := ValidateNamespaceID(expectedNamespaceID); err != nil {
		return nil, err
	}
	if err := validateStateDir(dir); err != nil {
		return nil, err
	}
	s := &Store{
		dir:              dir,
		maxGlobalSlugs:   DefaultMaxGlobalSlugs,
		pickName:         agentname.Random,
		maxSnapshotBytes: DefaultMaxSnapshotBytes,
		ops:              defaultFSOps(),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}

	lockFile, err := acquireExclusiveLock(dir, false)
	if err != nil {
		return nil, err
	}
	fail := func(err error) (*Store, error) {
		_ = syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN)
		_ = lockFile.Close()
		return nil, err
	}

	fenced, err := hasFencedMarker(dir)
	if err != nil {
		return fail(err)
	}
	if fenced && recoveryCP == nil {
		return fail(ErrFenced)
	}

	raw, err := readSnapshotFile(dir, s.maxSnapshotBytes)
	if err != nil {
		return fail(err)
	}
	snap, digest, err := parseAndValidateSnapshot(raw, s.maxGlobalSlugs, s.maxSnapshotBytes)
	if err != nil {
		return fail(err)
	}
	if snap.NamespaceID != expectedNamespaceID {
		return fail(fmt.Errorf("%w: got %q, want %q", ErrNamespaceMismatch, snap.NamespaceID, expectedNamespaceID))
	}
	if recoveryCP != nil {
		if err := matchCheckpoint(snap.NamespaceID, snap.Revision, digest, *recoveryCP); err != nil {
			return fail(err)
		}
		if fenced {
			if err := clearFencedMarker(dir); err != nil {
				return fail(err)
			}
		}
	}

	s.lockFile = lockFile
	s.snap = snap
	s.readSnapshot.Store(snap)
	s.sha256 = digest
	s.snapshotBytes = len(raw)
	return s, nil
}

// RecoverWithCheckpoint re-reads snapshot.json from disk under the already-held
// writer flock, verifies all three independent checkpoint fields, clears any
// persistent dirty/fenced state on exact match, and reconciles the in-memory
// snapshot. Fails closed without clearing the fence on any mismatch.
func (s *Store) RecoverWithCheckpoint(checkpoint Checkpoint) error {
	if err := validateCheckpointSpec(checkpoint); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return ErrClosed
	}
	raw, err := readSnapshotFile(s.dir, s.maxSnapshotBytes)
	if err != nil {
		return err
	}
	snap, digest, err := parseAndValidateSnapshot(raw, s.maxGlobalSlugs, s.maxSnapshotBytes)
	if err != nil {
		return err
	}
	if err := matchCheckpoint(snap.NamespaceID, snap.Revision, digest, checkpoint); err != nil {
		return err
	}
	if err := s.ops.removeFence(s.dir); err != nil {
		return err
	}
	if err := s.ops.syncAfterUnlink(s.dir); err != nil {
		return err
	}
	s.snap = snap
	s.readSnapshot.Store(snap)
	s.sha256 = digest
	s.snapshotBytes = len(raw)
	s.fenced.Store(false)
	s.fenceErr = nil
	return nil
}

// Close releases the process-lifetime file lock and prevents further writes.
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	s.readSnapshot.Store(nil)
	if s.lockFile != nil {
		_ = syscall.Flock(int(s.lockFile.Fd()), syscall.LOCK_UN)
		err := s.lockFile.Close()
		s.lockFile = nil
		return err
	}
	return nil
}

// Dir returns the absolute state directory path.
func (s *Store) Dir() string { return s.dir }

// NamespaceID returns the immutable namespace ID.
func (s *Store) NamespaceID() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.snap == nil {
		return ""
	}
	return s.snap.NamespaceID
}

// IsFenced reports wait-free whether the store is fenced after uncertain I/O.
func (s *Store) IsFenced() bool {
	return s.fenced.Load()
}

// Inspect returns a point-in-time summary of the in-memory durable snapshot.
func (s *Store) Inspect() VerificationReport {
	s.mu.Lock()
	defer s.mu.Unlock()
	clientsCopy := make(map[string]ClientRecord, len(s.snap.Clients))
	maps.Copy(clientsCopy, s.snap.Clients)
	return VerificationReport{
		NamespaceID:          s.snap.NamespaceID,
		Revision:             s.snap.Revision,
		SHA256:               s.sha256,
		SlugCount:            len(s.snap.Slugs),
		EnrollmentCount:      len(s.snap.Enrollments),
		CompactedEnrollments: s.snap.CompactedEnrollments,
		SnapshotBytes:        s.snapshotBytes,
		MaxSnapshotBytes:     s.maxSnapshotBytes,
		Fenced:               s.fenced.Load(),
		Clients:              clientsCopy,
	}
}

// LookupEnrollment reads the last committed immutable snapshot without
// waiting for filesystem I/O. Closed and fenced stores provide no authority.
func (s *Store) LookupEnrollment(name string) (agentpki.IdentityClaims, bool) {
	snapshot := s.readSnapshot.Load()
	if snapshot == nil || s.fenced.Load() {
		return agentpki.IdentityClaims{}, false
	}
	enr, ok := snapshot.Enrollments[name]
	if !ok {
		return agentpki.IdentityClaims{}, false
	}
	nonce, err := agentpki.ParseNonceHex(enr.NonceHex)
	if err != nil {
		return agentpki.IdentityClaims{}, false
	}
	return agentpki.IdentityClaims{
		Name:               name,
		Client:             enr.Client,
		EnrolledAtUnixNano: enr.EnrolledAtUnixNano,
		Nonce:              nonce,
		LeafSPKIDigest:     enr.LeafSPKI,
		PrincipalID:        enr.PrincipalID,
		PendingSPKI:        enr.PendingSPKI,
		IssuerSPKIDigest:   enr.IssuerSPKI,
	}, true
}

// maxEnrollBytes reserves 1/8 of maxSnapshotBytes (2 MiB of 16 MiB by default)
// exclusively for CommitConfigState revocation/cutoff/removal writes so
// emergency cutoffs remain writable even when live enrollments reach capacity.
func (s *Store) maxEnrollBytes() int {
	limit := s.maxSnapshotBytes * 7 / 8
	if limit <= 0 {
		return s.maxSnapshotBytes
	}
	return limit
}

func (s *Store) persistNextLocked(nextSnap *Snapshot, sizeLimit int) error {
	// 1. Check serialized size bound BEFORE touching disk; deterministic capacity
	//    refusal preserves prior writable state without fencing.
	data, digest, err := encodeSnapshot(nextSnap, sizeLimit)
	if err != nil {
		return err
	}

	// 2. Write-ahead durable dirty fence marker BEFORE mutating snapshot.json.
	//    A definite creation refusal (ErrWriteRefused) leaves disk untouched
	//    and does not claim a restart-persistent fence; any error after the
	//    marker exists fences both the running store and fresh Open.
	if err := s.ops.writeFence(s.dir); err != nil {
		if errors.Is(err, ErrWriteRefused) {
			return err
		}
		s.fenced.Store(true)
		s.fenceErr = err
		return fmt.Errorf("%w: %v", ErrFenced, err)
	}

	// 3. Atomic snapshot temp/fsync/rename/dir-fsync. Any failure or crash here
	//    leaves the durable fenced marker on disk so both the running store and
	//    any fresh Open fail closed until checkpoint recovery.
	if err := writeSnapshotAtomic(s.dir, s.ops, data); err != nil {
		s.fenced.Store(true)
		s.fenceErr = err
		return fmt.Errorf("%w: %v", ErrFenced, err)
	}

	// 4. Single commit point: snapshot.json and its directory entry are now
	//    durably synced on disk. Advance in-memory state immediately so memory
	//    and disk match before removing the dirty marker.
	s.snap = nextSnap
	s.sha256 = digest
	s.snapshotBytes = len(data)

	// 5. Remove the dirty fence marker. If unlink itself fails, the marker
	//    remains on disk, so fence the running store to match restart policy.
	if err := s.ops.removeFence(s.dir); err != nil {
		s.fenced.Store(true)
		s.fenceErr = err
		return fmt.Errorf("%w: %v", ErrFenced, err)
	}

	// 6. Best-effort directory fsync for the unlink. The snapshot is already
	// durably synced; if power is lost before the unlink reaches storage,
	// the marker reappears and fails closed on restart.
	_ = s.ops.syncAfterUnlink(s.dir)
	s.readSnapshot.Store(nextSnap)
	return nil
}

// enrollmentEntryBytes returns the canonical indented JSON byte size of one
// entry in Snapshot.Enrollments (including its trailing comma/newline).
func enrollmentEntryBytes(name string, rec EnrollmentRecord) int {
	digits := len(strconv.FormatInt(rec.EnrolledAtUnixNano, 10))
	extra := 0
	if rec.DisplayName != "" {
		raw, _ := json.Marshal(rec.DisplayName)
		extra = len(raw) + len("      \"display_name\": ,\n")
	}
	if rec.Parent != "" {
		extra += len(rec.Parent) + len("      \"parent\": \"\",\n")
	}
	if rec.PrincipalID != "" {
		extra += len(rec.PrincipalID) + len("      \"principal_id\": \"\",\n")
	}
	if rec.PendingSPKI != "" {
		extra += len(rec.PendingSPKI) + len("      \"pending_spki\": \"\",\n")
	}
	return extra + 140 + len(name) + len(rec.Client) + digits + len(rec.NonceHex) + len(rec.LeafSPKI) + len(rec.IssuerSPKI)
}

func activeClientCountWith(clients map[string]ClientRecord, include string) int {
	n := 0
	for name, c := range clients {
		if !c.Removed && name != include {
			n++
		}
	}
	if include != "" {
		n++
	}
	return max(1, n)
}

// compactRetiredEnrollments drops enrollment records that are irreversibly
// unable to authenticate under any future configuration (removed clients,
// records at or before a durable client cutoff, or records past the 365-day
// hard ceiling on max_identity_age), while leaving slug sequence counters
// intact so historical names are never reissued.
func compactRetiredEnrollments(snap *Snapshot, now time.Time) {
	for enrName, enr := range snap.Enrollments {
		cRec := snap.Clients[enr.Client]
		cutOff := cRec.Removed || (cRec.HasCutoff && enr.EnrolledAtUnixNano <= cRec.CutoffUnixNano)
		beyondMax := !now.Before(time.Unix(0, enr.EnrolledAtUnixNano).UTC().Add(maxPossibleIdentityAge))
		if cutOff || beyondMax {
			delete(snap.Enrollments, enrName)
			snap.CompactedEnrollments++
		}
	}
}

// compactExpiredEnrollments drops enrollment records past the active
// maxIdentityAge while leaving slug sequence counters intact so historical
// names are never reissued.
func compactExpiredEnrollments(snap *Snapshot, now time.Time, maxIdentityAge time.Duration) int {
	if maxIdentityAge <= 0 {
		return 0
	}
	compacted := 0
	for enrName, enr := range snap.Enrollments {
		if !now.Before(time.Unix(0, enr.EnrolledAtUnixNano).UTC().Add(maxIdentityAge)) {
			delete(snap.Enrollments, enrName)
			snap.CompactedEnrollments++
			compacted++
		}
	}
	return compacted
}

func (s *Store) checkEnrollmentCapacityLocked(nextSnap *Snapshot, client string) error {
	// When multiple active clients share the namespace, reserve an equal share
	// of the enrollment byte budget per active client so one bootstrap token
	// cannot exhaust capacity for others.
	if activeClients := activeClientCountWith(nextSnap.Clients, ""); activeClients > 1 {
		baseSnap := &Snapshot{
			Version:              nextSnap.Version,
			NamespaceID:          nextSnap.NamespaceID,
			Revision:             nextSnap.Revision,
			CompactedEnrollments: nextSnap.CompactedEnrollments,
			Slugs:                nextSnap.Slugs,
			Clients:              nextSnap.Clients,
			Enrollments:          map[string]EnrollmentRecord{},
		}
		baseData, _, err := encodeSnapshot(baseSnap, s.maxEnrollBytes())
		if err != nil {
			return err
		}
		availEnrollBytes := max(0, s.maxEnrollBytes()-len(baseData)-3)
		clientShare := availEnrollBytes / activeClients
		clientEnrollBytes := 0
		for enrName, enr := range nextSnap.Enrollments {
			if enr.Client == client {
				clientEnrollBytes += enrollmentEntryBytes(enrName, enr)
			}
		}
		if clientEnrollBytes > clientShare {
			return fmt.Errorf("%w: client %q live enrollments (%d bytes) exceed fair share (%d bytes across %d active clients)",
				ErrClientEnrollmentCap, client, clientEnrollBytes, clientShare, activeClients)
		}
	}

	// Enforce both the 7/8 enrollment cap and worst-case cutoff headroom for all
	// registered clients before touching disk.
	worstBytes, err := worstCaseCutoffSnapshotBytes(nextSnap)
	if err != nil {
		return err
	}
	if worstBytes > s.maxSnapshotBytes {
		return fmt.Errorf("%w: worst-case cutoff size %d > %d bytes", ErrSnapshotTooLarge, worstBytes, s.maxSnapshotBytes)
	}
	if _, _, err := encodeSnapshot(nextSnap, s.maxEnrollBytes()); err != nil {
		return err
	}
	return nil
}

// Reserve atomically samples trusted UTC time, compacts expired or retired
// enrollment records (keeping monotonic slug counters so names are never
// reused), enforces watermark, cutoff, per-client fair enrollment shares, and
// reserved revocation headroom, chooses the name (see chooseSlug), records
// the immutable durable enrollment entry, and persists the snapshot before
// signing.
func (s *Store) Reserve(params ReserveParams, nowFn func() time.Time) (Reservation, error) {
	if err := validateClientName(params.Client); err != nil {
		return Reservation{}, err
	}
	if _, err := agentpki.ValidateSPKIDigest(params.LeafSPKI); err != nil {
		return Reservation{}, err
	}
	if _, err := agentpki.ValidateSPKIDigest(params.IssuerSPKI); err != nil {
		return Reservation{}, err
	}
	if params.MaxIdentityAge < 0 {
		return Reservation{}, errors.New("namestore: max_identity_age must not be negative")
	}
	if nowFn == nil {
		nowFn = time.Now
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return Reservation{}, ErrClosed
	}
	if s.fenced.Load() {
		return Reservation{}, fmt.Errorf("%w: %v", ErrFenced, s.fenceErr)
	}

	rec := s.snap.Clients[params.Client]
	if rec.Removed || rec.Blocked {
		return Reservation{}, ErrClientRemoved
	}

	now := nowFn().UTC()
	if !IsValidUnixNano(now) {
		return Reservation{}, ErrClockOutOfRange
	}
	nowNs := now.UnixNano()
	if rec.HasWatermark && nowNs <= rec.WatermarkUnixNano {
		return Reservation{}, ErrClockNotAdvanced
	}
	if rec.HasCutoff && nowNs <= rec.CutoffUnixNano {
		return Reservation{}, ErrCutoffActive
	}

	nextSnap := s.snap.clone()
	if params.MaxIdentityAge > 0 {
		compactRetiredEnrollments(nextSnap, now)
		if len(nextSnap.Enrollments) >= DefaultCompactThreshold {
			compactExpiredEnrollments(nextSnap, now, params.MaxIdentityAge)
		}
	}

	slug, err := s.chooseSlug(nextSnap)
	if err != nil {
		return Reservation{}, err
	}
	allocatedSeq, exists := nextSnap.Slugs[slug]
	if exists {
		nextSnap.Slugs[slug] = allocatedSeq + 1
	} else {
		nextSnap.Slugs[slug] = 1
		rec.IntroducedSlugs++
	}

	name, err := agentpki.FormatName(slug, allocatedSeq)
	if err != nil {
		return Reservation{}, err
	}
	if nextSnap.Revision == math.MaxUint64 {
		return Reservation{}, errors.New("namestore: snapshot revision overflow")
	}

	rec.HasWatermark = true
	rec.WatermarkUnixNano = nowNs
	nextSnap.Clients[params.Client] = rec
	if params.Parent != "" {
		parent, ok := nextSnap.Enrollments[params.Parent]
		if !ok || parent.Client != params.Client || parent.IssuerSPKI != params.IssuerSPKI ||
			(params.MaxIdentityAge > 0 && !now.Before(time.Unix(0, parent.EnrolledAtUnixNano).Add(params.MaxIdentityAge))) {
			return Reservation{}, ErrUnknownRecord
		}
	}
	nextSnap.Enrollments[name] = EnrollmentRecord{
		Parent:             params.Parent,
		Client:             params.Client,
		EnrolledAtUnixNano: nowNs,
		NonceHex:           hex.EncodeToString(params.Nonce[:]),
		LeafSPKI:           params.LeafSPKI,
		IssuerSPKI:         params.IssuerSPKI,
	}
	nextSnap.Revision++

	if err := s.checkEnrollmentCapacityLocked(nextSnap, params.Client); err != nil {
		if params.MaxIdentityAge > 0 && compactExpiredEnrollments(nextSnap, now, params.MaxIdentityAge) > 0 {
			err = s.checkEnrollmentCapacityLocked(nextSnap, params.Client)
		}
		if err != nil {
			return Reservation{}, err
		}
	}
	if err := s.persistNextLocked(nextSnap, s.maxEnrollBytes()); err != nil {
		return Reservation{}, err
	}

	return Reservation{
		Name:               name,
		Slug:               slug,
		Seq:                allocatedSeq,
		EnrolledAtUnixNano: nowNs,
		Revision:           nextSnap.Revision,
	}, nil
}

// chooseSlug picks the slug for the next name. It prefers a slug that has
// never been allocated, so the name carries no suffix, and tries
// freshNameAttempts picks for one. When every pick was used before, or the
// namespace holds DefaultMaxGlobalSlugs slugs, it takes a used slug whose
// counter has room, and the name gets the next suffix.
func (s *Store) chooseSlug(snap *Snapshot) (string, error) {
	canIntroduce := len(snap.Slugs) < s.maxGlobalSlugs
	reuse := ""
	for range freshNameAttempts {
		slug, err := s.pickName()
		if err != nil {
			return "", err
		}
		if err := agentpki.ValidateSlug(slug); err != nil {
			return "", fmt.Errorf("namestore: name picker: %w", err)
		}
		next, used := snap.Slugs[slug]
		if !used {
			if canIntroduce {
				return slug, nil
			}
			continue
		}
		if reuse == "" && next <= agentpki.MaxNameSeq {
			reuse = slug
		}
	}
	if reuse != "" {
		return reuse, nil
	}
	used := make([]string, 0, len(snap.Slugs))
	for slug, next := range snap.Slugs {
		if next <= agentpki.MaxNameSeq {
			used = append(used, slug)
		}
	}
	if len(used) == 0 {
		return "", ErrNamesExhausted
	}
	sort.Strings(used)
	return used[0], nil
}

// CommitConfigState validates client cutoff advances, monotonic non-decrease,
// initial client registration, client removals, and re-adds against durable
// watermarks/cutoffs, reserves worst-case cutoff space when registering
// clients, and persists any snapshot changes.
func (s *Store) CommitConfigState(clients map[string]ClientCutoffSpec) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return ErrClosed
	}
	if s.fenced.Load() {
		return fmt.Errorf("%w: %v", ErrFenced, s.fenceErr)
	}

	nextSnap := s.snap.clone()
	changed := false
	addedClient := false

	existingNames := make([]string, 0, len(nextSnap.Clients))
	for name := range nextSnap.Clients {
		existingNames = append(existingNames, name)
	}
	sort.Strings(existingNames)

	for _, name := range existingNames {
		if _, present := clients[name]; !present {
			rec := nextSnap.Clients[name]
			if !rec.Removed {
				rec.Removed = true
				nextSnap.Clients[name] = rec
				changed = true
			}
		}
	}

	configuredNames := make([]string, 0, len(clients))
	for name := range clients {
		configuredNames = append(configuredNames, name)
	}
	sort.Strings(configuredNames)

	for _, name := range configuredNames {
		if err := validateClientName(name); err != nil {
			return err
		}
		spec := clients[name]
		rec, exists := nextSnap.Clients[name]

		if !exists {
			if spec.HasCutoff {
				rec.HasCutoff = true
				rec.CutoffUnixNano = spec.CutoffUnixNano
			}
			nextSnap.Clients[name] = rec
			changed = true
			addedClient = true
			continue
		}

		if rec.Removed {
			if !spec.HasCutoff {
				return fmt.Errorf("%w: client %q", ErrReaddCutoff, name)
			}
			if rec.HasCutoff && spec.CutoffUnixNano <= rec.CutoffUnixNano {
				return fmt.Errorf("%w: client %q cutoff must be strictly beyond prior cutoff", ErrReaddCutoff, name)
			}
			if rec.HasWatermark && spec.CutoffUnixNano < rec.WatermarkUnixNano {
				return fmt.Errorf("%w: client %q cutoff must be at least durable watermark", ErrStaleCutoff, name)
			}
			rec.Removed = false
			rec.HasCutoff = true
			rec.CutoffUnixNano = spec.CutoffUnixNano
			nextSnap.Clients[name] = rec
			changed = true
			addedClient = true
			continue
		}

		if rec.HasCutoff {
			if !spec.HasCutoff {
				return fmt.Errorf("%w: client %q", ErrCutoffDecrease, name)
			}
			if spec.CutoffUnixNano < rec.CutoffUnixNano {
				return fmt.Errorf("%w: client %q", ErrCutoffDecrease, name)
			}
			if spec.CutoffUnixNano > rec.CutoffUnixNano {
				if rec.HasWatermark && spec.CutoffUnixNano < rec.WatermarkUnixNano {
					return fmt.Errorf("%w: client %q", ErrStaleCutoff, name)
				}
				rec.CutoffUnixNano = spec.CutoffUnixNano
				nextSnap.Clients[name] = rec
				changed = true
			}
		} else if spec.HasCutoff {
			if rec.HasWatermark && spec.CutoffUnixNano < rec.WatermarkUnixNano {
				return fmt.Errorf("%w: client %q", ErrStaleCutoff, name)
			}
			rec.HasCutoff = true
			rec.CutoffUnixNano = spec.CutoffUnixNano
			nextSnap.Clients[name] = rec
			changed = true
		}
	}

	if changed {
		if nextSnap.Revision == math.MaxUint64 {
			return errors.New("namestore: snapshot revision overflow")
		}
		nextSnap.Revision++
		if addedClient {
			worstBytes, err := worstCaseCutoffSnapshotBytes(nextSnap)
			if err != nil {
				return err
			}
			if worstBytes > s.maxSnapshotBytes {
				return fmt.Errorf("%w: worst-case cutoff size %d > %d bytes", ErrSnapshotTooLarge, worstBytes, s.maxSnapshotBytes)
			}
		}
		if err := s.persistNextLocked(nextSnap, s.maxSnapshotBytes); err != nil {
			return err
		}
	}
	return nil
}

// RotateKey stages one replacement under the current key. Only the authenticated
// use of that replacement commits it and retires the previous key.
func (s *Store) RotateKey(p agentpki.SealedPrincipal, pending string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return ErrClosed
	}
	if s.fenced.Load() {
		return ErrFenced
	}
	rec, ok := s.snap.Enrollments[p.Name()]
	if !ok || rec.Client != p.Client() || rec.EnrolledAtUnixNano != p.EnrolledAtUnixNano() || rec.IssuerSPKI != p.IssuerSPKIDigest() || (rec.PrincipalID != "" && rec.PrincipalID != p.ID()) {
		return errors.New("enrollment changed during rotation")
	}
	if pending != "" {
		if _, err := agentpki.ValidateSPKIDigest(pending); err != nil {
			return err
		}
		if rec.LeafSPKI != p.LeafSPKIDigest() || rec.LeafSPKI == pending {
			return errors.New("invalid rotation source or target")
		}
		rec.PrincipalID = p.ID()
		rec.PendingSPKI = pending
	} else {
		if rec.PendingSPKI == "" || rec.PendingSPKI != p.LeafSPKIDigest() {
			return errors.New("replacement key is no longer pending")
		}
		rec.LeafSPKI, rec.PendingSPKI = rec.PendingSPKI, ""
	}
	next := s.snap.clone()
	next.Enrollments[p.Name()] = rec
	next.Revision++
	return s.persistNextLocked(next, s.maxEnrollBytes())
}
