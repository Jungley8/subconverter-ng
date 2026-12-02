// Package config holds the application-level configuration: where the server
// listens and the default fetch (access) settings. It is intentionally small —
// per-request behaviour is driven by URL parameters, not this file.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

type Fetch struct {
	UserAgent       string        `yaml:"user_agent"`
	Proxy           string        `yaml:"proxy"`            // default upstream proxy for all fetches
	FlareSolverrURL string        `yaml:"flaresolverr_url"` // e.g. http://127.0.0.1:8191/v1
	Timeout         time.Duration `yaml:"timeout"`

	// CacheTTL is the in-memory TTL cache lifetime for successful remote GETs
	// (subscriptions + rulesets), keyed by URL. Default 300s when zero. Set to a
	// negative value to disable caching.
	CacheTTL time.Duration `yaml:"cache_ttl"`

	// AllowPrivateIPs controls SSRF protection. By default (false), requests to
	// private, loopback, multicast, or link-local IPs are blocked, and redirects
	// to them are rejected.
	AllowPrivateIPs bool `yaml:"allow_private_ips"`

	// AllowPrivateCIDRs lists private/CGNAT prefixes that stay reachable while
	// SSRF protection remains on for everything else. Accepts CIDRs or single
	// IPs (e.g. "100.106.251.111/32" or "fd7a:115c:a1e0::/48"). Use this
	// instead of allow_private_ips when only one internal host is needed.
	AllowPrivateCIDRs []string `yaml:"allow_private_cidrs"`
}

// RateLimit configures per-client-IP rate limiting on the expensive /sub
// endpoint. When Enabled is false the limiter is a no-op pass-through.
type RateLimit struct {
	Enabled           bool     `yaml:"enabled"`
	RequestsPerMinute int      `yaml:"requests_per_minute"`
	Burst             int      `yaml:"burst"`
	TrustedProxies    []string `yaml:"trusted_proxies"` // CIDRs or IPs of reverse proxies whose XFF/X-Real-IP are trusted
}

// Insert configures the insert_url feature: a fixed set of node URLs the server
// merges into every conversion (subconverter's insert_url). Prepend controls
// ordering relative to the user's subscription nodes; Enabled is the default
// that the &insert= URL param can override per request.
type Insert struct {
	URLs    []string `yaml:"urls"`
	Prepend bool     `yaml:"prepend"`
	Enabled bool     `yaml:"enabled"`
}

type ConfigPreset struct {
	Name string `yaml:"name" json:"name"`
	URL  string `yaml:"url" json:"url"`
}

type Config struct {
	Listen         string    `yaml:"listen"`
	APIAccessToken string    `yaml:"api_access_token"` // optional token protecting /sub and /flushcache
	Fetch          Fetch     `yaml:"fetch"`
	RateLimit      RateLimit `yaml:"ratelimit"`
	Insert         Insert    `yaml:"insert"`

	// DefaultConfigURL is the remote external INI config (the &config=
	// groups/rules source) used when a /sub request omits &config=. URL only.
	// An explicit &config= param always wins. When set but the fetch fails,
	// the request fails instead of silently falling back to an empty config.
	DefaultConfigURL string         `yaml:"default_config_url"`
	ConfigPresets    []ConfigPreset `yaml:"config_presets"`
}

// Default returns a config with sane defaults applied.
func Default() *Config {
	return &Config{
		Listen: ":25500",
		Fetch:  Fetch{Timeout: 30 * time.Second},
		RateLimit: RateLimit{
			Enabled:           true,
			RequestsPerMinute: 30,
			Burst:             10,
		},
		// insert_url defaults: feature on (no-op until URLs are configured),
		// inserted nodes placed before the user's subscription nodes.
		Insert: Insert{
			Prepend: true,
			Enabled: true,
		},
	}
}

// Load reads a YAML config file (if path is non-empty and exists) and then
// applies environment overrides. Missing file is not an error.
func Load(path string) (*Config, error) {
	cfg := Default()
	if path != "" {
		if data, err := os.ReadFile(path); err == nil {
			if err := yaml.Unmarshal(data, cfg); err != nil {
				return nil, err
			}
		} else if !os.IsNotExist(err) {
			return nil, err
		}
	}
	if err := applyEnv(cfg); err != nil {
		return nil, err
	}
	if cfg.Fetch.Timeout == 0 {
		cfg.Fetch.Timeout = 30 * time.Second
	}
	// Backfill rate-limit defaults for values left unset (e.g. a config file
	// that toggles `enabled` but omits the numeric fields).
	if cfg.RateLimit.RequestsPerMinute == 0 {
		cfg.RateLimit.RequestsPerMinute = 30
	}
	if cfg.RateLimit.Burst == 0 {
		cfg.RateLimit.Burst = 10
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// Validate checks for configuration errors and enforces fail-closed guarantees.
func (c *Config) Validate() error {
	if strings.TrimSpace(c.Listen) == "" {
		return errors.New("config: listen address cannot be empty")
	}
	if c.Fetch.Timeout < 0 {
		return errors.New("config: fetch.timeout cannot be negative")
	}
	for _, raw := range c.Fetch.AllowPrivateCIDRs {
		p, ok := parseCIDROrIP(raw)
		if !ok {
			return fmt.Errorf("config: invalid fetch.allow_private_cidrs entry %q: must be a valid IP or CIDR", raw)
		}
		// Reject prefixes that include public address space: a typo like
		// 0.0.0.0/0 would otherwise turn SSRF protection off by accident.
		minBits := 8
		if p.Addr().Is6() {
			minBits = 16
		}
		if p.Bits() < minBits || !isSpecialAddr(p.Addr()) {
			return fmt.Errorf("config: fetch.allow_private_cidrs entry %q must be a private/CGNAT/reserved range (/%d or narrower)", raw, minBits)
		}
	}
	if c.RateLimit.RequestsPerMinute < 0 {
		return errors.New("config: ratelimit.requests_per_minute cannot be negative")
	}
	if c.RateLimit.Burst < 0 {
		return errors.New("config: ratelimit.burst cannot be negative")
	}
	for _, raw := range c.RateLimit.TrustedProxies {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		if _, err := netip.ParsePrefix(trimmed); err != nil {
			if _, err := netip.ParseAddr(trimmed); err != nil {
				return fmt.Errorf("config: invalid trusted_proxies entry %q: must be valid IP or CIDR", raw)
			}
		}
	}
	if c.Fetch.Proxy != "" {
		u, err := url.Parse(c.Fetch.Proxy)
		if err != nil {
			return fmt.Errorf("config: invalid fetch.proxy: %w", err)
		}
		scheme := strings.ToLower(u.Scheme)
		if scheme != "http" && scheme != "https" && scheme != "socks5" && scheme != "socks5h" {
			return fmt.Errorf("config: unsupported scheme %q for fetch.proxy (must be http, https, socks5, or socks5h)", scheme)
		}
	}
	if c.Fetch.FlareSolverrURL != "" {
		u, err := url.Parse(c.Fetch.FlareSolverrURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
			return fmt.Errorf("config: invalid fetch.flaresolverr_url %q", c.Fetch.FlareSolverrURL)
		}
	}
	if c.DefaultConfigURL != "" {
		u, err := url.Parse(c.DefaultConfigURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
			return fmt.Errorf("config: invalid default_config_url %q", c.DefaultConfigURL)
		}
	}
	if len(c.ConfigPresets) > 0 {
		seen := make(map[string]struct{}, len(c.ConfigPresets))
		for i, p := range c.ConfigPresets {
			name := strings.TrimSpace(p.Name)
			if name == "" {
				return fmt.Errorf("config: config_presets[%d] name cannot be empty", i)
			}
			if _, dup := seen[name]; dup {
				return fmt.Errorf("config: duplicate config_presets name %q", name)
			}
			seen[name] = struct{}{}

			rawURL := strings.TrimSpace(p.URL)
			if rawURL == "" {
				return fmt.Errorf("config: config_presets[%d] (%q) url cannot be empty", i, name)
			}
			u, err := url.Parse(rawURL)
			if err != nil {
				return fmt.Errorf("config: invalid config_presets[%d] (%q) url %q: %w", i, name, rawURL, err)
			}
			scheme := strings.ToLower(u.Scheme)
			if scheme != "http" && scheme != "https" {
				return fmt.Errorf("config: invalid config_presets[%d] (%q) url %q: must be http or https URL", i, name, rawURL)
			}
			if u.Hostname() == "" {
				return fmt.Errorf("config: invalid config_presets[%d] (%q) url %q: missing host", i, name, rawURL)
			}
		}
	}
	for _, raw := range c.Insert.URLs {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			return errors.New("config: insert.urls cannot contain empty entries")
		}
		link := trimmed
		if rest, ok := strings.CutPrefix(trimmed, "tag:"); ok {
			name, tail, found := strings.Cut(rest, ",")
			if !found || strings.TrimSpace(name) == "" || strings.TrimSpace(tail) == "" {
				return fmt.Errorf("config: invalid insert.urls entry %q: tag must be tag:<name>,<url>", raw)
			}
			link = strings.TrimSpace(tail)
		}
		u, err := url.Parse(link)
		if err != nil {
			return fmt.Errorf("config: invalid insert.urls entry %q: %w", raw, err)
		}
		scheme := strings.ToLower(u.Scheme)
		if scheme != "http" && scheme != "https" {
			return fmt.Errorf("config: invalid insert.urls entry %q: must be http or https URL", raw)
		}
		if u.Host == "" {
			return fmt.Errorf("config: invalid insert.urls entry %q: missing host", raw)
		}
	}
	return nil
}

func applyEnv(cfg *Config) error {
	if v := os.Getenv("SUBNG_LISTEN"); v != "" {
		cfg.Listen = v
	}
	if v := os.Getenv("SUBNG_PROXY"); v != "" {
		cfg.Fetch.Proxy = v
	}
	if v := os.Getenv("SUBNG_FLARESOLVERR_URL"); v != "" {
		cfg.Fetch.FlareSolverrURL = v
	}
	if v := os.Getenv("SUBNG_USER_AGENT"); v != "" {
		cfg.Fetch.UserAgent = v
	}
	if v := os.Getenv("SUBNG_CACHE_TTL"); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			cfg.Fetch.CacheTTL = d
		}
	}
	if v := os.Getenv("SUBNG_RATELIMIT_ENABLED"); v != "" {
		if b, err := parseBool(v); err == nil {
			cfg.RateLimit.Enabled = b
		}
	}
	if v := os.Getenv("SUBNG_RATELIMIT_RPM"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			cfg.RateLimit.RequestsPerMinute = n
		}
	}
	if v := os.Getenv("SUBNG_RATELIMIT_BURST"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			cfg.RateLimit.Burst = n
		}
	}
	if v := os.Getenv("SUBNG_INSERT_URLS"); v != "" {
		var urls []string
		for _, u := range strings.Split(v, ",") {
			if u = strings.TrimSpace(u); u != "" {
				urls = append(urls, u)
			}
		}
		cfg.Insert.URLs = urls
	}
	if v := os.Getenv("SUBNG_INSERT_PREPEND"); v != "" {
		if b, err := parseBool(v); err == nil {
			cfg.Insert.Prepend = b
		}
	}
	if v := os.Getenv("SUBNG_INSERT_ENABLED"); v != "" {
		if b, err := parseBool(v); err == nil {
			cfg.Insert.Enabled = b
		}
	}
	if v := os.Getenv("SUBNG_API_ACCESS_TOKEN"); v != "" {
		cfg.APIAccessToken = v
	}
	if v := os.Getenv("SUBNG_ALLOW_PRIVATE_IPS"); v != "" {
		if b, err := parseBool(v); err == nil {
			cfg.Fetch.AllowPrivateIPs = b
		}
	}
	if v := os.Getenv("SUBNG_ALLOW_PRIVATE_CIDRS"); v != "" {
		var cidrs []string
		for _, p := range strings.Split(v, ",") {
			if p = strings.TrimSpace(p); p != "" {
				cidrs = append(cidrs, p)
			}
		}
		cfg.Fetch.AllowPrivateCIDRs = cidrs
	}
	if v := os.Getenv("SUBNG_TRUSTED_PROXIES"); v != "" {
		var proxies []string
		for _, p := range strings.Split(v, ",") {
			if p = strings.TrimSpace(p); p != "" {
				proxies = append(proxies, p)
			}
		}
		cfg.RateLimit.TrustedProxies = proxies
	}
	if v := strings.TrimSpace(os.Getenv("SUBNG_DEFAULT_CONFIG_URL")); v != "" {
		cfg.DefaultConfigURL = v
	}
	if v := strings.TrimSpace(os.Getenv("SUBNG_CONFIG_PRESETS")); v != "" {
		var presets []ConfigPreset
		if err := json.Unmarshal([]byte(v), &presets); err != nil {
			return fmt.Errorf("config: invalid SUBNG_CONFIG_PRESETS: %w", err)
		}
		if presets == nil {
			return errors.New("config: invalid SUBNG_CONFIG_PRESETS: must be a JSON array")
		}
		cfg.ConfigPresets = presets
	}
	return nil
}

// parseBool accepts the common truthy/falsey spellings in addition to those
// understood by strconv.ParseBool.
func parseBool(v string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "true", "1", "yes", "on":
		return true, nil
	case "false", "0", "no", "off":
		return false, nil
	}
	return strconv.ParseBool(v)
}

var (
	cgnatPrefix    = netip.MustParsePrefix("100.64.0.0/10") // RFC 6598
	reservedPrefix = netip.MustParsePrefix("240.0.0.0/4")   // reserved + broadcast
)

// isSpecialAddr reports whether addr is private, loopback, link-local,
// multicast, unspecified, CGNAT, or reserved.
func isSpecialAddr(addr netip.Addr) bool {
	addr = addr.Unmap()
	return addr.IsLoopback() ||
		addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsInterfaceLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsUnspecified() ||
		cgnatPrefix.Contains(addr) ||
		reservedPrefix.Contains(addr)
}

// parseCIDROrIP parses a CIDR or a single IP (as a host prefix).
func parseCIDROrIP(raw string) (netip.Prefix, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return netip.Prefix{}, false
	}
	if p, err := netip.ParsePrefix(trimmed); err == nil {
		return p.Masked(), true
	}
	if a, err := netip.ParseAddr(trimmed); err == nil {
		return netip.PrefixFrom(a, a.BitLen()), true
	}
	return netip.Prefix{}, false
}

// PrivateCIDRs returns the parsed allow_private_cidrs prefixes. Validate rejects
// invalid entries at startup; this skips anything unparsable so a bad entry can
// never fail open.
func (f Fetch) PrivateCIDRs() []netip.Prefix {
	out := make([]netip.Prefix, 0, len(f.AllowPrivateCIDRs))
	for _, raw := range f.AllowPrivateCIDRs {
		if p, ok := parseCIDROrIP(raw); ok {
			out = append(out, p)
		}
	}
	return out
}
