package shortlink

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestValidateKey(t *testing.T) {
	for _, good := range []string{"abc", "My_Key-1", "0123456789", strings.Repeat("a", 32)} {
		if err := ValidateKey(good); err != nil {
			t.Errorf("ValidateKey(%q) = %v, want nil", good, err)
		}
	}
	for _, bad := range []string{"", "ab", "-abc", "_abc", "a/b", "a.b", "a b", strings.Repeat("a", 33)} {
		if err := ValidateKey(bad); !errors.Is(err, ErrInvalidKey) {
			t.Errorf("ValidateKey(%q) = %v, want ErrInvalidKey", bad, err)
		}
	}
	for _, reserved := range []string{"config", "CONFIG", "short", "short-config", "config-presets", "sub", "api", "admin", "healthz", "readyz", "version", "flushcache"} {
		if err := ValidateKey(reserved); !errors.Is(err, ErrReservedKey) {
			t.Errorf("ValidateKey(%q) = %v, want ErrReservedKey", reserved, err)
		}
	}
}

func TestGenerateRandomKey(t *testing.T) {
	seen := make(map[string]struct{}, 200)
	for i := 0; i < 200; i++ {
		k, err := GenerateRandomKey()
		if err != nil {
			t.Fatalf("GenerateRandomKey() = %v", err)
		}
		if len(k) != RandomKeyLength {
			t.Fatalf("len(k) = %d, want %d", len(k), RandomKeyLength)
		}
		if err := ValidateKey(k); err != nil {
			t.Fatalf("generated key %q failed ValidateKey: %v", k, err)
		}
		if _, dup := seen[k]; dup {
			t.Fatalf("unexpected duplicate random key %q", k)
		}
		seen[k] = struct{}{}
	}
}

func TestExtractAndNormalizeQuery(t *testing.T) {
	schemeHost := "https://" + "s.example.com"
	q := url.Values{
		"url":        {schemeHost + "/sub"},
		"target":     {"clash"},
		"token":      {"secret"},
		"flushcache": {"1"},
		"nocache":    {"1"},
		"check":      {"true"},
	}
	raw, err := ExtractRawQuery(schemeHost+"/sub?"+q.Encode(), "")
	if err != nil {
		t.Fatalf("ExtractRawQuery() = %v", err)
	}
	norm, vals, err := NormalizeQuery(raw)
	if err != nil {
		t.Fatalf("NormalizeQuery() = %v", err)
	}
	for _, stripped := range []string{"token", "flushcache", "nocache", "check"} {
		if vals.Has(stripped) || strings.Contains(norm, stripped) {
			t.Errorf("NormalizeQuery leaked stripped param %q: %s", stripped, norm)
		}
	}
	if vals.Get("target") != "clash" {
		t.Errorf("target = %q, want clash", vals.Get("target"))
	}

	n1, _, err := NormalizeQuery("url=a&target=clash")
	if err != nil {
		t.Fatal(err)
	}
	n2, _, err := NormalizeQuery("?target=clash&url=a")
	if err != nil {
		t.Fatal(err)
	}
	if n1 != n2 {
		t.Errorf("non-deterministic normalization: %q vs %q", n1, n2)
	}

	oversized := "target=clash&url=" + strings.Repeat("a", MaxQueryBytes+1)
	if _, _, err := NormalizeQuery(oversized); !errors.Is(err, ErrQueryTooLarge) {
		t.Errorf("oversized query err = %v, want ErrQueryTooLarge", err)
	}

	if _, err := ExtractRawQuery("", ""); !errors.Is(err, ErrInvalidQuery) {
		t.Errorf("empty ExtractRawQuery err = %v, want ErrInvalidQuery", err)
	}
	if _, err := ExtractRawQuery(schemeHost+"/sub", ""); !errors.Is(err, ErrInvalidQuery) {
		t.Errorf("URL without query err = %v, want ErrInvalidQuery", err)
	}
}

func TestFileStoreLifecycleAndDedup(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "shortlinks.json")
	now := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)

	store, err := OpenFileStore(path, FileStoreOptions{
		MaxEntries:     10,
		AllowCustomKey: true,
		Now:            func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("OpenFileStore() = %v", err)
	}

	e1, created, err := store.Create("target=clash&url=a", CreateOptions{UseDefaultTTL: true})
	if err != nil || !created {
		t.Fatalf("Create #1 = (%+v, %v, %v), want created=true", e1, created, err)
	}
	if e1.Custom {
		t.Error("random key should have Custom=false")
	}

	e1Dup, created, err := store.Create("target=clash&url=a", CreateOptions{UseDefaultTTL: true})
	if err != nil || created || e1Dup.Key != e1.Key {
		t.Fatalf("Create dedup = (%+v, %v, %v), want key=%s created=false", e1Dup, created, err, e1.Key)
	}

	eCustom, created, err := store.Create("target=clash&url=a", CreateOptions{Key: "my-home", UseDefaultTTL: true})
	if err != nil || !created || eCustom.Key != "my-home" || !eCustom.Custom {
		t.Fatalf("Create custom = (%+v, %v, %v)", eCustom, created, err)
	}

	if _, _, err := store.Create("target=clash&url=b", CreateOptions{Key: "my-home", UseDefaultTTL: true}); !errors.Is(err, ErrKeyExists) {
		t.Fatalf("duplicate custom key err = %v, want ErrKeyExists", err)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat %s: %v", path, err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("store file perm = %o, want 0600", perm)
	}

	now = now.Add(time.Minute)
	updated, err := store.Update("my-home", "target=singbox&url=b", UpdateOptions{UpdateTTL: true, TTL: time.Hour})
	if err != nil {
		t.Fatalf("Update() = %v", err)
	}
	if updated.Query != "target=singbox&url=b" || updated.UpdatedAt.IsZero() || updated.ExpiresAt.IsZero() {
		t.Fatalf("unexpected updated entry: %+v", updated)
	}

	reloaded, err := OpenFileStore(path, FileStoreOptions{
		MaxEntries:     10,
		AllowCustomKey: true,
		Now:            func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("reopen OpenFileStore() = %v", err)
	}
	got, ok := reloaded.Get("my-home")
	if !ok || got.Query != "target=singbox&url=b" {
		t.Fatalf("reloaded Get(my-home) = (%+v, %v)", got, ok)
	}

	now = now.Add(2 * time.Hour)
	if _, ok := reloaded.Get("my-home"); ok {
		t.Error("expected expired key to miss on Get")
	}
	if _, err := reloaded.Update("my-home", "target=clash&url=c", UpdateOptions{}); !errors.Is(err, ErrNotFound) {
		t.Errorf("Update expired err = %v, want ErrNotFound", err)
	}
	if err := reloaded.Delete("my-home"); !errors.Is(err, ErrNotFound) {
		t.Errorf("Delete expired err = %v, want ErrNotFound", err)
	}

	if err := reloaded.Delete(e1.Key); err != nil {
		t.Fatalf("Delete(%s) = %v", e1.Key, err)
	}
	if _, ok := reloaded.Get(e1.Key); ok {
		t.Error("deleted entry still returned by Get")
	}
}

func TestFileStoreCapacityAndPurge(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "shortlinks.json")
	now := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)

	store, err := OpenFileStore(path, FileStoreOptions{
		MaxEntries: 2,
		Now:        func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	if _, _, err := store.Create("target=clash&url=1", CreateOptions{TTL: time.Minute}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.Create("target=clash&url=2", CreateOptions{UseDefaultTTL: true}); err != nil {
		t.Fatal(err)
	}

	if _, _, err := store.Create("target=clash&url=3", CreateOptions{UseDefaultTTL: true}); !errors.Is(err, ErrStoreFull) {
		t.Fatalf("Create on full store = %v, want ErrStoreFull", err)
	}

	now = now.Add(2 * time.Minute)
	if _, _, err := store.Create("target=clash&url=3", CreateOptions{UseDefaultTTL: true}); err != nil {
		t.Fatalf("Create after expiry purge = %v, want nil", err)
	}
}

func TestFileStoreFailClosed(t *testing.T) {
	t.Run("corrupt JSON rejected", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "shortlinks.json")
		if err := os.WriteFile(path, []byte("{bad json"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := OpenFileStore(path, FileStoreOptions{}); err == nil {
			t.Fatal("expected error on corrupt JSON")
		}
	})

	t.Run("unsupported version rejected", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "shortlinks.json")
		if err := os.WriteFile(path, []byte(`{"version": 99, "entries": {}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := OpenFileStore(path, FileStoreOptions{}); err == nil {
			t.Fatal("expected error on unsupported version")
		}
	})

	t.Run("symlink rejected", func(t *testing.T) {
		dir := t.TempDir()
		target := filepath.Join(dir, "real.json")
		if err := os.WriteFile(target, []byte(`{"version":1,"entries":{}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(dir, "shortlinks.json")
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		if _, err := OpenFileStore(link, FileStoreOptions{}); err == nil {
			t.Fatal("expected error on symlink store path")
		}
	})
}

func TestFileStoreConcurrentRace(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "shortlinks.json")
	store, err := OpenFileStore(path, FileStoreOptions{
		MaxEntries:     200,
		AllowCustomKey: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			q := fmt.Sprintf("target=clash&url=sub-%d", i%4)
			e, _, err := store.Create(q, CreateOptions{UseDefaultTTL: true})
			if err != nil {
				t.Errorf("Create(%d) = %v", i, err)
				return
			}
			for j := 0; j < 20; j++ {
				if _, ok := store.Get(e.Key); !ok {
					t.Errorf("Get(%s) missed", e.Key)
				}
			}
		}(i)
	}
	wg.Wait()
}

func TestFileStoreExpiringEntriesDoNotPolluteDedup(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "shortlinks.json")
	now := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)

	store, err := OpenFileStore(path, FileStoreOptions{
		MaxEntries: 10,
		Now:        func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	expiring, created, err := store.Create("target=clash&url=exp", CreateOptions{
		TTL:           5 * time.Minute,
		UseDefaultTTL: false,
	})
	if err != nil || !created || expiring.ExpiresAt.IsZero() {
		t.Fatalf("Create expiring = (%+v, %v, %v)", expiring, created, err)
	}

	perm, created, err := store.Create("target=clash&url=exp", CreateOptions{
		UseDefaultTTL: true,
	})
	if err != nil || !created {
		t.Fatalf("Create permanent = (%+v, %v, %v), want new permanent entry", perm, created, err)
	}
	if perm.Key == expiring.Key || !perm.ExpiresAt.IsZero() {
		t.Fatalf("permanent Create reused expiring entry: perm=%+v expiring=%+v", perm, expiring)
	}

	updated, err := store.Update(perm.Key, "target=clash&url=exp", UpdateOptions{
		UpdateTTL: true,
		TTL:       time.Hour,
	})
	if err != nil || updated.ExpiresAt.IsZero() {
		t.Fatalf("Update attach TTL = (%+v, %v)", updated, err)
	}

	perm2, created, err := store.Create("target=clash&url=exp", CreateOptions{
		UseDefaultTTL: true,
	})
	if err != nil || !created || perm2.Key == perm.Key {
		t.Fatalf("Create after Update TTL = (%+v, %v, %v), want fresh permanent entry", perm2, created, err)
	}

	if err := store.Delete(perm2.Key); err != nil {
		t.Fatal(err)
	}
	reopened, err := OpenFileStore(path, FileStoreOptions{
		MaxEntries: 10,
		Now:        func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	perm3, created, err := reopened.Create("target=clash&url=exp", CreateOptions{
		UseDefaultTTL: true,
	})
	if err != nil || !created || perm3.Key == expiring.Key || perm3.Key == perm.Key {
		t.Fatalf("Create after reopen = (%+v, %v, %v), want fresh permanent entry", perm3, created, err)
	}
}
