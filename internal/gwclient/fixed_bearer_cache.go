package gwclient

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"syscall"
	"time"
)

const (
	fixedBearerCacheFile  = "fixed-bearers.json"
	legacyHCloudCache     = "hcloud-bearers.json"
	bearerMigrationMarker = "fixed-bearer-cache-v1"
	fixedBearerCacheLimit = 64
)

type fixedBearerRequest struct {
	audience     string
	prefix       string
	grants       string // Hetzner project-wide grant set
	missingGrant error
}

// cachedBearer contains only metadata. The token is fetched over mTLS.
type cachedBearer struct {
	ID        string    `json:"id"`
	IssuedAt  time.Time `json:"issued_at"`
	ExpiresAt time.Time `json:"expires_at"`
	Grants    string    `json:"grants,omitempty"`
}

func (b cachedBearer) reusable(now time.Time, grants string) bool {
	margin := min(10*time.Minute, b.ExpiresAt.Sub(b.IssuedAt)/10)
	return b.Grants == grants && validFixedBearerID(b.ID) &&
		margin > 0 && !now.Before(b.IssuedAt) && now.Before(b.ExpiresAt.Add(-margin))
}

// fixedBearerBatch holds the workspace shared lock to prevent pruning and
// one generation lock for all audiences used by a handoff. Both descriptors
// close on a successful exec.
type fixedBearerBatch struct {
	session       *GatewaySession
	lock          *WorkspaceLock
	workspaceLock *WorkspaceLock
	cache         map[string]cachedBearer
	previous      []byte
	minted        []string
	staged        bool
}

func (s *GatewaySession) openFixedBearerBatch(ctx context.Context) (_ *fixedBearerBatch, err error) {
	workspaceLock, err := s.Workspace.LockSharedContext(ctx)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			_ = workspaceLock.Unlock()
		}
	}()
	current, err := s.Workspace.CurrentGenerationID()
	if err != nil {
		return nil, err
	}
	if current != s.generation().ID {
		return nil, ErrGenerationRetired
	}
	gensFD, err := openPrivateSubdir(s.Workspace.dirFD, gensDirName)
	if err != nil {
		return nil, err
	}
	defer syscall.Close(gensFD)
	fd, err := openPrivateSubdir(gensFD, s.generation().ID)
	if err != nil {
		return nil, err
	}
	lock, err := acquireFlockContext(ctx, fd, syscall.LOCK_EX)
	if err != nil {
		return nil, err
	}
	cache, previous, err := loadFixedBearerCache(fd)
	if err != nil {
		_ = lock.Unlock()
		return nil, err
	}
	return &fixedBearerBatch{session: s, lock: lock, workspaceLock: workspaceLock, cache: cache, previous: previous}, nil
}

// migrateBearerCaches removes the legacy secret files on the first open
// of a validated workspace, even if the command never needs a bearer.
func (w *Workspace) migrateBearerCaches(ctx context.Context) error {
	marker := []byte("1")
	err := verifyPrivateFileContentAt(w.dirFD, bearerMigrationMarker, marker)
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	lock, err := w.LockExclusiveContext(ctx)
	if err != nil {
		return err
	}
	defer lock.Unlock()
	err = verifyPrivateFileContentAt(w.dirFD, bearerMigrationMarker, marker)
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	active, err := w.CurrentGenerationID()
	if err != nil && !errors.Is(err, ErrNotEnrolled) {
		return err
	}
	gensFD, err := openPrivateSubdir(w.dirFD, gensDirName)
	if err != nil {
		return err
	}
	defer syscall.Close(gensFD)
	names, err := listDirNamesAt(gensFD)
	if err != nil {
		return err
	}
	for _, name := range names {
		if validateGenerationID(name) != nil {
			continue
		}
		if err := migrateGenerationBearerCache(ctx, gensFD, name, name == active); err != nil {
			return err
		}
	}
	return writeFileAtomicAt(w.dirFD, bearerMigrationMarker, marker)
}

func migrateGenerationBearerCache(ctx context.Context, gensFD int, name string, active bool) error {
	fd, err := openPrivateSubdir(gensFD, name)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	files, err := listDirNamesAt(fd)
	if err != nil || len(legacyBearerFiles(files)) == 0 {
		_ = syscall.Close(fd)
		return err
	}
	lock, err := acquireFlockContext(ctx, fd, syscall.LOCK_EX)
	if err != nil {
		return err
	}
	defer lock.Unlock()
	if active {
		new, _, err := loadFixedBearerCache(fd)
		if err != nil {
			return err
		}
		legacy, err := readPrivateFileAt(fd, legacyHCloudCache, maxMetadataBytes)
		var old map[string]cachedBearer
		if err == nil && json.Unmarshal(legacy, &old) == nil && len(new) == 0 && len(old) > 0 && len(old) <= fixedBearerCacheLimit {
			for project, entry := range old {
				new["hetzner/"+project] = entry
			}
			if _, err := writeFixedBearerCache(fd, new); err != nil {
				return err
			}
		}
	}
	return removeLegacyBearerFiles(fd)
}

func loadFixedBearerCache(fd int) (map[string]cachedBearer, []byte, error) {
	cache := make(map[string]cachedBearer)
	raw, err := readPrivateFileAt(fd, fixedBearerCacheFile, maxMetadataBytes)
	if errors.Is(err, os.ErrNotExist) {
		return cache, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	if json.Unmarshal(raw, &cache) != nil || cache == nil || len(cache) > fixedBearerCacheLimit {
		return nil, nil, errors.New("invalid fixed bearer cache")
	}
	snapshot, err := json.Marshal(cache)
	return cache, snapshot, err
}

func legacyBearerFiles(names []string) []string {
	var legacy []string
	for _, name := range names {
		if name == legacyHCloudCache || strings.HasPrefix(name, ".tmp."+legacyHCloudCache+".") {
			legacy = append(legacy, name)
		}
	}
	return legacy
}

func removeLegacyBearerFiles(fd int) error {
	names, err := listDirNamesAt(fd)
	if err != nil {
		return err
	}
	legacy := legacyBearerFiles(names)
	for _, name := range legacy {
		if err := syscall.Unlinkat(fd, name); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove legacy bearer cache: %w", err)
		}
	}
	if len(legacy) > 0 {
		return syscall.Fsync(fd)
	}
	return nil
}

func (p *fixedBearerBatch) get(ctx context.Context, req fixedBearerRequest) (fixedBearer, error) {
	s := p.session
	if b := p.cache[req.audience]; b.reusable(s.now(), req.grants) {
		value, live, err := s.getFixedBearer(ctx, b.ID, req)
		if err != nil {
			return fixedBearer{}, err
		}
		if live {
			b.ExpiresAt = value.ExpiresAt
			if b.reusable(s.now(), req.grants) {
				return value, nil
			}
		}
	}
	b, err := s.issueFixedBearer(ctx, req.audience, req.prefix, req.missingGrant)
	if err != nil {
		return fixedBearer{}, err
	}
	now := s.now()
	for audience, entry := range p.cache {
		if !now.Before(entry.ExpiresAt) {
			delete(p.cache, audience)
		}
	}
	p.cache[req.audience] = cachedBearer{b.ID, now, b.ExpiresAt, req.grants}
	if len(p.cache) > fixedBearerCacheLimit {
		oldest := ""
		for audience, entry := range p.cache {
			if audience != req.audience && (oldest == "" || entry.ExpiresAt.Before(p.cache[oldest].ExpiresAt)) {
				oldest = audience
			}
		}
		delete(p.cache, oldest)
	}
	p.minted = append(p.minted, b.ID)
	return b, nil
}

func (p *fixedBearerBatch) stage() error {
	if len(p.minted) == 0 {
		return nil
	}
	p.staged = true
	_, err := writeFixedBearerCache(p.lock.fd, p.cache)
	return err
}

func (p *fixedBearerBatch) finish(ctx context.Context, delivered bool) {
	if p == nil || p.lock == nil {
		return
	}
	if !delivered {
		if p.staged && (p.previous == nil || writeFileAtomicAt(p.lock.fd, fixedBearerCacheFile, p.previous) != nil) {
			_ = syscall.Unlinkat(p.lock.fd, fixedBearerCacheFile)
			_ = syscall.Fsync(p.lock.fd)
		}
		deleteCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer cancel()
		for _, id := range p.minted {
			p.session.deleteFixedBearerBeforeDeadline(deleteCtx, id)
		}
	}
	_ = p.lock.Unlock()
	_ = p.workspaceLock.Unlock()
	p.lock = nil
}

func writeFixedBearerCache(fd int, cache map[string]cachedBearer) ([]byte, error) {
	raw, err := json.Marshal(cache)
	if err == nil {
		err = writeFileAtomicAt(fd, fixedBearerCacheFile, raw)
	}
	if err != nil {
		return nil, fmt.Errorf("save fixed bearer cache: %w", err)
	}
	return raw, nil
}
