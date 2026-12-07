package gwclient

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"syscall"
	"time"
)

const (
	hcloudCacheFile  = "hcloud-bearers.json"
	hcloudCacheLimit = 64
)

type cachedHCloudBearer struct {
	hcloudBearer
	IssuedAt time.Time `json:"issued_at"`
	Grants   string    `json:"grants"`
}

func (b cachedHCloudBearer) reusable(now time.Time, grants string) bool {
	margin := min(10*time.Minute, b.ExpiresAt.Sub(b.IssuedAt)/10)
	return b.Grants == grants && validHCloudBearerID(b.ID) && validHCloudBearer(b.Token) &&
		margin > 0 && !now.Before(b.IssuedAt) && now.Before(b.ExpiresAt.Add(-margin))
}

// hcloudPending holds the generation directory lock through publication or
// exec. The descriptor closes on successful exec, allowing another invocation
// to reuse the bearer. A failed handoff rolls back while the lock is held.
type hcloudPending struct {
	session  *GatewaySession
	lock     *WorkspaceLock
	id       string
	previous []byte
}

// FinishHandoff releases a newly minted bearer if the child did not exec or
// the export did not publish. Previously shared bearers remain live.
func (w *HCloudWiring) FinishHandoff(ctx context.Context, delivered bool) {
	p := w.pending
	if p == nil {
		return
	}
	w.pending = nil
	p.finish(ctx, delivered)
}

func (p *hcloudPending) finish(ctx context.Context, delivered bool) {
	if !delivered {
		if p.previous == nil || writeFileAtomicAt(p.lock.fd, hcloudCacheFile, p.previous) != nil {
			_ = syscall.Unlinkat(p.lock.fd, hcloudCacheFile)
			_ = syscall.Fsync(p.lock.fd)
		}
		p.session.deleteHCloudBearer(ctx, p.id)
	}
	_ = p.lock.Unlock()
	_ = p.session.Close()
}

func (s *GatewaySession) prepareHCloudBearer(ctx context.Context, project, grants string) (hcloudBearer, *hcloudPending, error) {
	gensFD, err := openPrivateSubdir(s.Workspace.dirFD, gensDirName)
	if err != nil {
		return hcloudBearer{}, nil, err
	}
	defer syscall.Close(gensFD)
	genFD, err := openPrivateSubdir(gensFD, s.generation().ID)
	if err != nil {
		return hcloudBearer{}, nil, err
	}
	// This lock is independent of the workspace lock used by enrollment
	// and config publication. Keep the latter free across bearer requests.
	lock, err := acquireFlockContext(ctx, genFD, syscall.LOCK_EX)
	if err != nil {
		return hcloudBearer{}, nil, err
	}
	var pending *hcloudPending
	defer func() {
		if pending == nil {
			_ = lock.Unlock()
		}
	}()

	cache := make(map[string]cachedHCloudBearer)
	previous, err := readPrivateFileAt(genFD, hcloudCacheFile, maxMetadataBytes)
	if err == nil {
		if json.Unmarshal(previous, &cache) != nil || cache == nil || len(cache) > hcloudCacheLimit {
			return hcloudBearer{}, nil, errors.New("invalid Hetzner bearer cache")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return hcloudBearer{}, nil, err
	}

	now := s.now()
	if b := cache[project]; b.reusable(now, grants) {
		expiry, live, err := s.checkHCloudBearer(ctx, b.ID, project)
		if err != nil {
			return hcloudBearer{}, nil, err
		}
		if live {
			b.ExpiresAt = expiry
			if b.reusable(s.now(), grants) {
				return b.hcloudBearer, nil, nil
			}
		} else {
			delete(cache, project)
			previous, err = saveHCloudBearerCache(genFD, cache)
			if err != nil {
				return hcloudBearer{}, nil, err
			}
		}
	}
	b, err := s.issueHCloudBearer(ctx, project)
	if err != nil {
		return hcloudBearer{}, nil, err
	}
	now = s.now()
	for name, entry := range cache {
		if !now.Before(entry.ExpiresAt) {
			delete(cache, name)
		}
	}
	cache[project] = cachedHCloudBearer{hcloudBearer: b, IssuedAt: now, Grants: grants}
	if len(cache) > hcloudCacheLimit {
		oldest := ""
		for name, entry := range cache {
			if name != project && (oldest == "" || entry.ExpiresAt.Before(cache[oldest].ExpiresAt)) {
				oldest = name
			}
		}
		delete(cache, oldest)
	}
	pending = &hcloudPending{session: s, lock: lock, id: b.ID, previous: previous}
	if _, err := saveHCloudBearerCache(genFD, cache); err != nil {
		pending.finish(ctx, false)
		return hcloudBearer{}, nil, err
	}
	return b, pending, nil
}

func saveHCloudBearerCache(genFD int, cache map[string]cachedHCloudBearer) ([]byte, error) {
	raw, err := json.Marshal(cache)
	if err == nil {
		err = writeFileAtomicAt(genFD, hcloudCacheFile, raw)
	}
	if err != nil {
		return nil, fmt.Errorf("save Hetzner bearer cache: %w", err)
	}
	return raw, nil
}
