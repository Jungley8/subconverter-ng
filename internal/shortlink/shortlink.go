package shortlink

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"
)

const (
	MaxQueryBytes    = 12288
	RandomKeyLength  = 10
	MaxRandomRetries = 5
)

var (
	ErrNotFound          = errors.New("shortlink: not found")
	ErrKeyExists         = errors.New("shortlink: key already exists")
	ErrInvalidKey        = errors.New("shortlink: invalid key format (must match ^[a-zA-Z0-9][a-zA-Z0-9_-]{2,31}$)")
	ErrReservedKey       = errors.New("shortlink: key is reserved")
	ErrCustomKeyDisabled = errors.New("shortlink: custom key is disabled")
	ErrStoreFull         = errors.New("shortlink: store capacity limit reached")
	ErrQueryTooLarge     = errors.New("shortlink: normalized query exceeds 12288 bytes")
	ErrInvalidQuery      = errors.New("shortlink: invalid or empty query")
)

type Entry struct {
	Key       string    `json:"key"`
	Query     string    `json:"query"`
	Hash      string    `json:"hash"`
	Custom    bool      `json:"custom,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at,omitempty"`
	ExpiresAt time.Time `json:"expires_at,omitempty"`
}

func (e Entry) IsExpired(now time.Time) bool {
	return !e.ExpiresAt.IsZero() && !now.Before(e.ExpiresAt)
}

type CreateOptions struct {
	Key           string
	TTL           time.Duration
	UseDefaultTTL bool
}

type UpdateOptions struct {
	TTL       time.Duration
	UpdateTTL bool
}

type Store interface {
	Get(key string) (Entry, bool)
	Create(normalizedQuery string, opts CreateOptions) (entry Entry, created bool, err error)
	Update(key, normalizedQuery string, opts UpdateOptions) (Entry, error)
	Delete(key string) error
}

var keyPattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{2,31}$`)

var reservedKeys = map[string]struct{}{
	"config":         {},
	"short":          {},
	"short-config":   {},
	"config-presets": {},
	"sub":            {},
	"api":            {},
	"admin":          {},
	"healthz":        {},
	"readyz":         {},
	"version":        {},
	"flushcache":     {},
}

func ValidateKey(key string) error {
	if !keyPattern.MatchString(key) {
		return ErrInvalidKey
	}
	if _, reserved := reservedKeys[strings.ToLower(key)]; reserved {
		return ErrReservedKey
	}
	return nil
}

const base62Alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

func GenerateRandomKey() (string, error) {
	const maxUnbiased = 248
	out := make([]byte, RandomKeyLength)
	buf := make([]byte, RandomKeyLength*2)
	pos := 0
	for pos < RandomKeyLength {
		if _, err := rand.Read(buf); err != nil {
			return "", fmt.Errorf("shortlink: crypto/rand: %w", err)
		}
		for _, b := range buf {
			if b >= maxUnbiased {
				continue
			}
			out[pos] = base62Alphabet[b%62]
			pos++
			if pos == RandomKeyLength {
				break
			}
		}
	}
	return string(out), nil
}

var strippedParams = map[string]struct{}{
	"token":      {},
	"flushcache": {},
	"nocache":    {},
	"check":      {},
}

func ExtractRawQuery(rawURL, rawQuery string) (string, error) {
	rawQuery = strings.TrimSpace(rawQuery)
	rawURL = strings.TrimSpace(rawURL)
	if rawQuery != "" {
		q := strings.TrimPrefix(rawQuery, "?")
		if q == "" {
			return "", ErrInvalidQuery
		}
		return q, nil
	}
	if rawURL == "" {
		return "", ErrInvalidQuery
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidQuery, err)
	}
	if u.RawQuery == "" {
		return "", ErrInvalidQuery
	}
	return u.RawQuery, nil
}

func NormalizeQuery(rawQuery string) (string, url.Values, error) {
	rawQuery = strings.TrimPrefix(strings.TrimSpace(rawQuery), "?")
	if rawQuery == "" {
		return "", nil, ErrInvalidQuery
	}
	vals, err := url.ParseQuery(rawQuery)
	if err != nil {
		return "", nil, fmt.Errorf("%w: %v", ErrInvalidQuery, err)
	}
	for k := range vals {
		if _, strip := strippedParams[strings.ToLower(k)]; strip {
			delete(vals, k)
		}
	}
	encoded := vals.Encode()
	if encoded == "" {
		return "", nil, ErrInvalidQuery
	}
	if len(encoded) > MaxQueryBytes {
		return "", nil, ErrQueryTooLarge
	}
	return encoded, vals, nil
}

func HashQuery(normalizedQuery string) string {
	sum := sha256.Sum256([]byte(normalizedQuery))
	return hex.EncodeToString(sum[:])
}
