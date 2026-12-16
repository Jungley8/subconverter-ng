package shortlink

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const storeFormatVersion = 1

type filePayload struct {
	Version int              `json:"version"`
	Entries map[string]Entry `json:"entries"`
}

type FileStoreOptions struct {
	MaxEntries     int
	DefaultTTL     time.Duration
	AllowCustomKey bool
	Now            func() time.Time
}

type FileStore struct {
	path      string
	opts      FileStoreOptions
	mu        sync.RWMutex
	entries   map[string]Entry
	hashToKey map[string]string
}

var _ Store = (*FileStore)(nil)

func OpenFileStore(path string, opts FileStoreOptions) (*FileStore, error) {
	if path == "" {
		return nil, errors.New("shortlink: store path cannot be empty")
	}
	cleanPath := filepath.Clean(path)
	if opts.MaxEntries <= 0 {
		opts.MaxEntries = 1000
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}

	dir := filepath.Dir(cleanPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("shortlink: create store directory %s: %w", dir, err)
	}

	probe, err := os.CreateTemp(dir, ".shortlinks-probe-*")
	if err != nil {
		return nil, fmt.Errorf("shortlink: store directory %s is not writable: %w", dir, err)
	}
	probeName := probe.Name()
	_ = probe.Close()
	_ = os.Remove(probeName)

	fs := &FileStore{
		path:      cleanPath,
		opts:      opts,
		entries:   make(map[string]Entry),
		hashToKey: make(map[string]string),
	}

	info, err := os.Lstat(cleanPath)
	if err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("shortlink: store path %s must not be a symlink", cleanPath)
		}
		if info.IsDir() {
			return nil, fmt.Errorf("shortlink: store path %s is a directory", cleanPath)
		}
		data, err := os.ReadFile(cleanPath)
		if err != nil {
			return nil, fmt.Errorf("shortlink: read store %s: %w", cleanPath, err)
		}
		var payload filePayload
		if err := json.Unmarshal(data, &payload); err != nil {
			return nil, fmt.Errorf("shortlink: corrupt store file %s: %w", cleanPath, err)
		}
		if payload.Version != storeFormatVersion {
			return nil, fmt.Errorf("shortlink: unsupported store version %d in %s (expected %d)", payload.Version, cleanPath, storeFormatVersion)
		}
		for k, e := range payload.Entries {
			if e.Key == "" {
				e.Key = k
			}
			if e.Hash == "" {
				e.Hash = HashQuery(e.Query)
			}
			fs.entries[k] = e
			if !e.Custom && e.ExpiresAt.IsZero() {
				if _, exists := fs.hashToKey[e.Hash]; !exists {
					fs.hashToKey[e.Hash] = k
				}
			}
		}
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("shortlink: stat store %s: %w", cleanPath, err)
	}

	return fs, nil
}

func (s *FileStore) Get(key string) (Entry, bool) {
	s.mu.RLock()
	e, ok := s.entries[key]
	s.mu.RUnlock()
	if !ok || e.IsExpired(s.opts.Now()) {
		return Entry{}, false
	}
	return e, true
}

func (s *FileStore) Create(normalizedQuery string, opts CreateOptions) (Entry, bool, error) {
	if normalizedQuery == "" {
		return Entry{}, false, ErrInvalidQuery
	}
	if len(normalizedQuery) > MaxQueryBytes {
		return Entry{}, false, ErrQueryTooLarge
	}

	hash := HashQuery(normalizedQuery)

	if opts.Key == "" && opts.UseDefaultTTL && s.opts.DefaultTTL == 0 {
		s.mu.RLock()
		if existingKey, ok := s.hashToKey[hash]; ok {
			if existing, exists := s.entries[existingKey]; exists && !existing.Custom && existing.ExpiresAt.IsZero() {
				s.mu.RUnlock()
				return existing, false, nil
			}
		}
		s.mu.RUnlock()
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.opts.Now().UTC()

	if opts.Key == "" && opts.UseDefaultTTL && s.opts.DefaultTTL == 0 {
		if existingKey, ok := s.hashToKey[hash]; ok {
			if existing, exists := s.entries[existingKey]; exists && !existing.Custom && existing.ExpiresAt.IsZero() {
				return existing, false, nil
			}
			delete(s.hashToKey, hash)
		}
	}

	isCustom := opts.Key != ""
	var key string
	var purgedExpired *Entry

	if isCustom {
		if !s.opts.AllowCustomKey {
			return Entry{}, false, ErrCustomKeyDisabled
		}
		if err := ValidateKey(opts.Key); err != nil {
			return Entry{}, false, err
		}
		key = opts.Key
		if existing, exists := s.entries[key]; exists {
			if !existing.IsExpired(now) {
				return Entry{}, false, ErrKeyExists
			}
			cp := existing
			purgedExpired = &cp
			delete(s.entries, key)
			if s.hashToKey[existing.Hash] == key {
				delete(s.hashToKey, existing.Hash)
			}
		}
	}

	var purgedMap map[string]Entry
	if len(s.entries) >= s.opts.MaxEntries {
		purgedMap = s.purgeExpiredLocked(now)
		if len(s.entries) >= s.opts.MaxEntries {
			for k, e := range purgedMap {
				s.entries[k] = e
			}
			if purgedExpired != nil {
				s.entries[purgedExpired.Key] = *purgedExpired
			}
			return Entry{}, false, ErrStoreFull
		}
	}

	if !isCustom {
		var err error
		for i := 0; i < MaxRandomRetries; i++ {
			candidate, gerr := GenerateRandomKey()
			if gerr != nil {
				err = gerr
				break
			}
			if existing, exists := s.entries[candidate]; !exists || existing.IsExpired(now) {
				if exists {
					cp := existing
					purgedExpired = &cp
					delete(s.entries, candidate)
					if s.hashToKey[existing.Hash] == candidate {
						delete(s.hashToKey, existing.Hash)
					}
				}
				key = candidate
				err = nil
				break
			}
			err = errors.New("shortlink: failed to allocate unique random key")
		}
		if err != nil {
			for k, e := range purgedMap {
				s.entries[k] = e
			}
			if purgedExpired != nil {
				s.entries[purgedExpired.Key] = *purgedExpired
			}
			return Entry{}, false, err
		}
	}

	ttl := opts.TTL
	if opts.UseDefaultTTL {
		ttl = s.opts.DefaultTTL
	}
	entry := Entry{
		Key:       key,
		Query:     normalizedQuery,
		Hash:      hash,
		Custom:    isCustom,
		CreatedAt: now,
	}
	if ttl > 0 {
		entry.ExpiresAt = now.Add(ttl)
	}

	prevHashOwner, hadPrevHashOwner := s.hashToKey[hash]
	indexPermanent := !isCustom && entry.ExpiresAt.IsZero()
	s.entries[key] = entry
	if indexPermanent {
		if _, exists := s.hashToKey[hash]; !exists {
			s.hashToKey[hash] = key
		}
	}

	if err := s.persistLocked(); err != nil {
		delete(s.entries, key)
		if indexPermanent {
			if hadPrevHashOwner {
				s.hashToKey[hash] = prevHashOwner
			} else {
				delete(s.hashToKey, hash)
			}
		}
		if purgedExpired != nil {
			s.entries[purgedExpired.Key] = *purgedExpired
		}
		for k, e := range purgedMap {
			s.entries[k] = e
		}
		return Entry{}, false, err
	}

	return entry, true, nil
}

func (s *FileStore) Update(key, normalizedQuery string, opts UpdateOptions) (Entry, error) {
	if normalizedQuery == "" {
		return Entry{}, ErrInvalidQuery
	}
	if len(normalizedQuery) > MaxQueryBytes {
		return Entry{}, ErrQueryTooLarge
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.opts.Now().UTC()
	old, ok := s.entries[key]
	if !ok || old.IsExpired(now) {
		return Entry{}, ErrNotFound
	}

	newHash := HashQuery(normalizedQuery)
	updated := old
	updated.Query = normalizedQuery
	updated.Hash = newHash
	updated.UpdatedAt = now
	if opts.UpdateTTL {
		if opts.TTL > 0 {
			updated.ExpiresAt = now.Add(opts.TTL)
		} else {
			updated.ExpiresAt = time.Time{}
		}
	}

	oldHashRemoved := false
	newHashSet := false
	prevNewHashOwner, hadPrevNewHashOwner := s.hashToKey[newHash]
	if !old.Custom {
		if s.hashToKey[old.Hash] == key && (old.Hash != newHash || !updated.ExpiresAt.IsZero()) {
			delete(s.hashToKey, old.Hash)
			oldHashRemoved = true
		}
		if updated.ExpiresAt.IsZero() {
			if _, exists := s.hashToKey[newHash]; !exists {
				s.hashToKey[newHash] = key
				newHashSet = true
			}
		}
	}
	s.entries[key] = updated

	if err := s.persistLocked(); err != nil {
		s.entries[key] = old
		if !old.Custom {
			if newHashSet {
				if hadPrevNewHashOwner {
					s.hashToKey[newHash] = prevNewHashOwner
				} else {
					delete(s.hashToKey, newHash)
				}
			}
			if oldHashRemoved {
				s.hashToKey[old.Hash] = key
			}
		}
		return Entry{}, err
	}

	return updated, nil
}

func (s *FileStore) Delete(key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.opts.Now().UTC()
	old, ok := s.entries[key]
	if !ok || old.IsExpired(now) {
		return ErrNotFound
	}

	delete(s.entries, key)
	removedHash := false
	if s.hashToKey[old.Hash] == key {
		delete(s.hashToKey, old.Hash)
		removedHash = true
	}

	if err := s.persistLocked(); err != nil {
		s.entries[key] = old
		if removedHash {
			s.hashToKey[old.Hash] = key
		}
		return err
	}
	return nil
}

func (s *FileStore) purgeExpiredLocked(now time.Time) map[string]Entry {
	var purged map[string]Entry
	for k, e := range s.entries {
		if e.IsExpired(now) {
			if purged == nil {
				purged = make(map[string]Entry)
			}
			purged[k] = e
			delete(s.entries, k)
			if s.hashToKey[e.Hash] == k {
				delete(s.hashToKey, e.Hash)
			}
		}
	}
	return purged
}

func (s *FileStore) persistLocked() error {
	payload := filePayload{
		Version: storeFormatVersion,
		Entries: s.entries,
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("shortlink: marshal store: %w", err)
	}
	data = append(data, '\n')

	dir := filepath.Dir(s.path)
	tmp, err := os.CreateTemp(dir, ".shortlinks-*.tmp")
	if err != nil {
		return fmt.Errorf("shortlink: create temp file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := func() {
		_ = os.Remove(tmpPath)
	}

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("shortlink: chmod temp file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("shortlink: write temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("shortlink: sync temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return fmt.Errorf("shortlink: close temp file: %w", err)
	}
	if err := os.Rename(tmpPath, s.path); err != nil {
		cleanup()
		return fmt.Errorf("shortlink: atomic rename: %w", err)
	}

	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}
