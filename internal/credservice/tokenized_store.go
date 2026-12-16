package credservice

import (
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"golang.org/x/crypto/nacl/secretbox"

	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
)

// The snapshot holds values and their metadata, never grants or enrollment
// certificates. Configuration edits invalidate approvals independently.
type tokenizedStore struct {
	path string
	key  [32]byte
}

type savedSecret struct {
	ID, CreatorID, CreatorName, Client, Description string
	CreatedAt                                       time.Time
	Value                                           []byte
}

// Allow for base64 expansion and metadata in addition to the value budget.
const maxTokenizedSnapshot = 2 * maxStoredTotalBytes

var (
	errTokenizedRead  = errors.New("cannot read encrypted tokenized.v1")
	errTokenizedWrite = errors.New("could not save encrypted tokenized secrets")
)

// restoreTokenized runs under the namespace lock before publishing this core.
// A missing key disables this feature without touching any existing file.
func (c *memoryCore) restoreTokenized() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	configured := c.cfg.Tokenize.StorageKey()
	if configured.IsEmpty() {
		return nil
	}
	raw := []byte(configured.Reveal())
	defer clear(raw)
	a := c.cfg.AgentIdentity
	key, err := hkdf.Key(sha256.New, raw, nil, "baxter/tokenized/v1\x00"+c.cfg.Instance+"\x00"+a.NamespaceID, 32)
	if err != nil {
		return err
	}
	defer clear(key)
	store := &tokenizedStore{path: filepath.Join(a.NameStateDir, "tokenized.v1"), key: [32]byte(key)}
	c.tokenized = store
	f, err := os.OpenFile(store.path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return errTokenizedRead
	}
	defer f.Close()
	var nonce [24]byte
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 ||
		info.Size() < int64(len(nonce)+secretbox.Overhead) || info.Size() > maxTokenizedSnapshot {
		return errTokenizedRead
	}
	data := make([]byte, info.Size())
	if _, err := io.ReadFull(f, data); err != nil {
		return errTokenizedRead
	}
	copy(nonce[:], data)
	plain, ok := secretbox.Open(nil, data[len(nonce):], &nonce, &store.key)
	if !ok {
		return errors.New("cannot authenticate tokenized.v1, check tokenize.encryption-key and the instance namespace")
	}
	defer clear(plain)
	var rows []savedSecret
	if err := json.Unmarshal(plain, &rows); err != nil {
		return errTokenizedRead
	}
	for _, row := range rows {
		usage := c.storedByCreator[row.CreatorID]
		if secretpolicy.ValidateStoredID(row.ID) != nil || c.stored[row.ID] != nil ||
			row.CreatorID == "" || row.CreatorName == "" || row.Client == "" || row.CreatedAt.IsZero() ||
			secretpolicy.ValidateDescription(row.Description) != nil ||
			len(row.Value) == 0 || len(row.Value) > secretpolicy.MaxStoredValueBytes ||
			usage.count >= maxStoredPerIdentity || usage.bytes+len(row.Value) > maxStoredBytesPerIdentity ||
			c.storedBytes+len(row.Value) > c.maxStoredBytes {
			return errTokenizedRead
		}
		c.addStoredLocked(&storedSecret{
			id: row.ID, creatorID: row.CreatorID, creatorName: row.CreatorName, client: row.Client,
			description: row.Description, createdAt: row.CreatedAt, value: row.Value,
		})
	}
	return nil
}

func (c *memoryCore) addStoredLocked(sec *storedSecret) {
	c.stored[sec.id] = sec
	c.storedBytes += len(sec.value)
	c.storedBytesByClient[sec.client] += len(sec.value)
	usage := c.storedByCreator[sec.creatorID]
	c.storedByCreator[sec.creatorID] = storedUsage{count: usage.count + 1, bytes: usage.bytes + len(sec.value)}
}

// updateStoredLocked commits an entire create or delete operation before
// publishing it to callers. Reads and grant changes never rewrite this file.
func (c *memoryCore) updateStoredLocked(add *storedSecret, remove []*storedSecret, now time.Time) error {
	if c.tokenized == nil {
		return errTokenizedWrite
	}
	omit := make(map[string]bool, len(remove))
	for _, sec := range remove {
		omit[sec.id] = true
	}
	rows := make([]savedSecret, 0, len(c.stored)-len(omit)+1)
	include := func(sec *storedSecret) {
		rows = append(rows, savedSecret{sec.id, sec.creatorID, sec.creatorName, sec.client, sec.description, sec.createdAt, sec.value})
	}
	for id, sec := range c.stored {
		if !omit[id] {
			include(sec)
		}
	}
	if add != nil {
		include(add)
	}
	changed, err := c.tokenized.write(rows)
	if changed {
		if add != nil {
			c.addStoredLocked(add)
		}
		for _, sec := range remove {
			c.removeStoredLocked(sec, now)
		}
	}
	if err != nil {
		c.queueWarnLocked("tokenized_snapshot_write_failed", "changed", changed)
		return errTokenizedWrite
	}
	return nil
}

func (s *tokenizedStore) write(rows []savedSecret) (bool, error) {
	if len(rows) == 0 {
		return replaceSnapshot(s.path, nil)
	}
	plain, err := json.Marshal(rows)
	if err != nil {
		return false, err
	}
	defer clear(plain)
	var nonce [24]byte
	if len(plain)+len(nonce)+secretbox.Overhead > maxTokenizedSnapshot {
		return false, errTokenizedWrite
	}
	rand.Read(nonce[:])
	return replaceSnapshot(s.path, secretbox.Seal(nonce[:], plain, &nonce, &s.key))
}
