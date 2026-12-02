package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestDefault(t *testing.T) {
	c := Default()
	if c.Listen != ":25500" || c.Fetch.Timeout != 30*time.Second {
		t.Errorf("defaults wrong: %+v", c)
	}
	if !c.RateLimit.Enabled || c.RateLimit.RequestsPerMinute != 30 || c.RateLimit.Burst != 10 {
		t.Errorf("ratelimit defaults wrong: %+v", c.RateLimit)
	}
	if c.DefaultConfigURL != "" {
		t.Errorf("default config URL should be empty by default, got %q", c.DefaultConfigURL)
	}
}

func TestInsertDefaultsAndEnv(t *testing.T) {
	c := Default()
	if !c.Insert.Enabled || !c.Insert.Prepend || len(c.Insert.URLs) != 0 {
		t.Errorf("insert defaults wrong: %+v", c.Insert)
	}

	t.Setenv("SUBNG_INSERT_URLS", "https://a/x , https://b/y")
	t.Setenv("SUBNG_INSERT_PREPEND", "false")
	t.Setenv("SUBNG_INSERT_ENABLED", "false")
	c, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	if c.Insert.Enabled || c.Insert.Prepend {
		t.Errorf("insert env bools not applied: %+v", c.Insert)
	}
	if len(c.Insert.URLs) != 2 || c.Insert.URLs[0] != "https://a/x" || c.Insert.URLs[1] != "https://b/y" {
		t.Errorf("insert URLs env not parsed/trimmed: %+v", c.Insert.URLs)
	}
}

func TestDefaultConfigURLFromFileAndEnv(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "app.yaml")
	yaml := "default_config_url: https://example.com/config.init\n"
	if err := os.WriteFile(path, []byte(yaml), 0o644); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if c.DefaultConfigURL != "https://example.com/config.init" {
		t.Errorf("default_config_url from file = %q", c.DefaultConfigURL)
	}

	// Env overrides the file.
	t.Setenv("SUBNG_DEFAULT_CONFIG_URL", "https://env.example.com/other.init")
	c, err = Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if c.DefaultConfigURL != "https://env.example.com/other.init" {
		t.Errorf("default_config_url from env = %q", c.DefaultConfigURL)
	}

	// Blank/whitespace env must not wipe the file value.
	t.Setenv("SUBNG_DEFAULT_CONFIG_URL", "   ")
	c, err = Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if c.DefaultConfigURL != "https://example.com/config.init" {
		t.Errorf("blank env wiped file value: %q", c.DefaultConfigURL)
	}
}

func TestRateLimitDefaultsBackfilled(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "app.yaml")
	// Toggle enabled off but omit the numeric fields: defaults must backfill.
	yaml := "ratelimit:\n  enabled: false\n"
	if err := os.WriteFile(path, []byte(yaml), 0o644); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if c.RateLimit.Enabled {
		t.Error("enabled should be false from file")
	}
	if c.RateLimit.RequestsPerMinute != 30 || c.RateLimit.Burst != 10 {
		t.Errorf("numeric defaults not backfilled: %+v", c.RateLimit)
	}
}

func TestRateLimitFromFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "app.yaml")
	yaml := "ratelimit:\n  enabled: true\n  requests_per_minute: 100\n  burst: 25\n"
	if err := os.WriteFile(path, []byte(yaml), 0o644); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !c.RateLimit.Enabled || c.RateLimit.RequestsPerMinute != 100 || c.RateLimit.Burst != 25 {
		t.Errorf("ratelimit from file wrong: %+v", c.RateLimit)
	}
}

func TestRateLimitEnvOverrides(t *testing.T) {
	t.Setenv("SUBNG_RATELIMIT_ENABLED", "false")
	t.Setenv("SUBNG_RATELIMIT_RPM", "120")
	t.Setenv("SUBNG_RATELIMIT_BURST", "40")

	c, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	if c.RateLimit.Enabled {
		t.Error("SUBNG_RATELIMIT_ENABLED=false not applied")
	}
	if c.RateLimit.RequestsPerMinute != 120 || c.RateLimit.Burst != 40 {
		t.Errorf("ratelimit env not applied: %+v", c.RateLimit)
	}
}

func TestLoadMissingFileUsesDefaults(t *testing.T) {
	c, err := Load("/nonexistent/path/app.yaml")
	if err != nil {
		t.Fatalf("missing file should not error: %v", err)
	}
	if c.Listen != ":25500" {
		t.Errorf("listen = %q", c.Listen)
	}
}

func TestLoadFromFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "app.yaml")
	yaml := "listen: \":9999\"\nfetch:\n  proxy: socks5://127.0.0.1:1080\n  flaresolverr_url: http://fs:8191/v1\n  timeout: 15s\n"
	if err := os.WriteFile(path, []byte(yaml), 0o644); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if c.Listen != ":9999" || c.Fetch.Proxy != "socks5://127.0.0.1:1080" {
		t.Errorf("file not loaded: %+v", c)
	}
	if c.Fetch.Timeout != 15*time.Second || c.Fetch.FlareSolverrURL != "http://fs:8191/v1" {
		t.Errorf("fetch fields wrong: %+v", c.Fetch)
	}
}

func TestEnvOverrides(t *testing.T) {
	t.Setenv("SUBNG_LISTEN", ":7000")
	t.Setenv("SUBNG_PROXY", "http://envproxy:8080")
	t.Setenv("SUBNG_FLARESOLVERR_URL", "http://envfs:8191/v1")
	t.Setenv("SUBNG_USER_AGENT", "env-ua")

	c, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	if c.Listen != ":7000" || c.Fetch.Proxy != "http://envproxy:8080" {
		t.Errorf("env not applied: %+v", c)
	}
	if c.Fetch.FlareSolverrURL != "http://envfs:8191/v1" || c.Fetch.UserAgent != "env-ua" {
		t.Errorf("env fetch not applied: %+v", c.Fetch)
	}
}

func TestCacheTTLFromFileAndEnv(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "app.yaml")
	yaml := "fetch:\n  cache_ttl: 120s\n"
	if err := os.WriteFile(path, []byte(yaml), 0o644); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if c.Fetch.CacheTTL != 120*time.Second {
		t.Errorf("cache_ttl from file = %v, want 120s", c.Fetch.CacheTTL)
	}

	// Env overrides the file.
	t.Setenv("SUBNG_CACHE_TTL", "45s")
	c, err = Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if c.Fetch.CacheTTL != 45*time.Second {
		t.Errorf("cache_ttl from env = %v, want 45s", c.Fetch.CacheTTL)
	}
}

func TestConfig_Validate(t *testing.T) {
	// 1. Default config is valid
	cfg := Default()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("default config should be valid: %v", err)
	}

	// 2. Empty listen address
	cfg.Listen = ""
	if err := cfg.Validate(); err == nil {
		t.Error("expected error for empty listen address")
	}
	cfg.Listen = ":25500"

	// 3. Negative timeout
	cfg.Fetch.Timeout = -1
	if err := cfg.Validate(); err == nil {
		t.Error("expected error for negative timeout")
	}
	cfg.Fetch.Timeout = 30 * time.Second

	// 4. Negative rate limit
	cfg.RateLimit.RequestsPerMinute = -1
	if err := cfg.Validate(); err == nil {
		t.Error("expected error for negative RPM")
	}
	cfg.RateLimit.RequestsPerMinute = 30

	// 5. Invalid trusted proxy
	cfg.RateLimit.TrustedProxies = []string{"10.0.0.0/8", "not-an-ip-or-cidr"}
	if err := cfg.Validate(); err == nil {
		t.Error("expected error for invalid trusted proxy")
	}
	cfg.RateLimit.TrustedProxies = []string{"10.0.0.0/8", "192.168.1.1"}
	if err := cfg.Validate(); err != nil {
		t.Errorf("valid trusted proxies failed: %v", err)
	}

	// 6. Invalid proxy scheme
	cfg.Fetch.Proxy = "ftp://proxy.com"
	if err := cfg.Validate(); err == nil {
		t.Error("expected error for ftp proxy scheme")
	}
	cfg.Fetch.Proxy = "socks5://proxy.com:1080"
	if err := cfg.Validate(); err != nil {
		t.Errorf("socks5 proxy scheme should be valid: %v", err)
	}

	// 7. Invalid flaresolverr URL
	cfg.Fetch.FlareSolverrURL = "ftp://flaresolverr:8191"
	if err := cfg.Validate(); err == nil {
		t.Error("expected error for non-http flaresolverr url")
	}
	cfg.Fetch.FlareSolverrURL = "http://flaresolverr:8191/v1"

	// 8. Invalid default config URL
	cfg.DefaultConfigURL = "://bad"
	if err := cfg.Validate(); err == nil {
		t.Error("expected error for bad default config url")
	}
	cfg.DefaultConfigURL = ""

	// 9. Insert.URLs validation
	cfg.Insert.URLs = []string{"https://example.com/sub", "http://example.org/sub"}
	if err := cfg.Validate(); err != nil {
		t.Errorf("valid insert URLs should pass: %v", err)
	}

	cfg.Insert.URLs = []string{"tag:Primary,https://example.com/sub", "tag:Other,http://example.org/sub"}
	if err := cfg.Validate(); err != nil {
		t.Errorf("valid tagged insert URLs should pass: %v", err)
	}

	for _, bad := range []string{
		"tag:",
		"tag:Primary",
		"tag:Primary,ftp://example.com/sub",
		"tag:Primary,http:///no-host",
		"tag:,https://example.com/sub",
		"tag:Primary,",
	} {
		cfg.Insert.URLs = []string{bad}
		if err := cfg.Validate(); err == nil {
			t.Errorf("expected error for tagged insert URL %q", bad)
		}
	}

	cfg.Insert.URLs = []string{""}
	if err := cfg.Validate(); err == nil {
		t.Error("expected error for empty insert URL entry")
	}

	cfg.Insert.URLs = []string{"ftp://example.com/sub"}
	if err := cfg.Validate(); err == nil {
		t.Error("expected error for non-http/https insert URL")
	}

	cfg.Insert.URLs = []string{"http:///no-host"}
	if err := cfg.Validate(); err == nil {
		t.Error("expected error for insert URL without host")
	}

	cfg.Insert.URLs = []string{"://bad-url"}
	if err := cfg.Validate(); err == nil {
		t.Error("expected error for unparseable insert URL")
	}
}

func TestConfig_AllowPrivateCIDRs(t *testing.T) {
	cases := []struct {
		name    string
		entries []string
		wantErr bool
	}{
		{"tailscale range", []string{"100.64.0.0/10"}, false},
		{"single cgnat ip", []string{"100.106.251.111"}, false},
		{"rfc1918", []string{"192.168.1.0/24"}, false},
		{"ipv6 ula", []string{"fd7a:115c:a1e0::/48"}, false},
		{"loopback", []string{"127.0.0.1"}, false},
		{"empty entry", []string{""}, true},
		{"garbage", []string{"not-a-cidr"}, true},
		{"public range", []string{"8.8.8.0/24"}, true},
		{"catch-all", []string{"0.0.0.0/0"}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Default()
			cfg.Fetch.AllowPrivateCIDRs = tc.entries
			err := cfg.Validate()
			if (err != nil) != tc.wantErr {
				t.Fatalf("Validate() error = %v, wantErr %v", err, tc.wantErr)
			}
		})
	}

	// Parsing keeps only valid entries; a plain IP becomes a host prefix.
	f := Fetch{AllowPrivateCIDRs: []string{"100.106.251.111", "fd7a:115c:a1e0::/48"}}
	got := f.PrivateCIDRs()
	if len(got) != 2 || got[0].String() != "100.106.251.111/32" || got[1].String() != "fd7a:115c:a1e0::/48" {
		t.Fatalf("PrivateCIDRs() = %v", got)
	}
}

func TestAllowPrivateCIDRsFromEnv(t *testing.T) {
	t.Setenv("SUBNG_ALLOW_PRIVATE_CIDRS", "100.106.251.111/32, fd7a:115c:a1e0::/48")
	c, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Fetch.AllowPrivateCIDRs) != 2 {
		t.Fatalf("env allowlist not applied: %v", c.Fetch.AllowPrivateCIDRs)
	}
	if got := c.Fetch.PrivateCIDRs(); len(got) != 2 {
		t.Fatalf("parsed allowlist = %v", got)
	}
}

func TestConfigPresetsFromFileAndEnv(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "app.yaml")
	yamlData := "config_presets:\n  - name: \"ACL4SSR\"\n    url: \"https://example.com/acl4ssr.ini\"\n  - name: \"Minimal\"\n    url: \"http://example.org/minimal.ini\"\n"
	if err := os.WriteFile(path, []byte(yamlData), 0o644); err != nil {
		t.Fatal(err)
	}

	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.ConfigPresets) != 2 {
		t.Fatalf("expected 2 presets from file, got %d: %+v", len(c.ConfigPresets), c.ConfigPresets)
	}
	if c.ConfigPresets[0].Name != "ACL4SSR" || c.ConfigPresets[0].URL != "https://example.com/acl4ssr.ini" {
		t.Errorf("preset[0] mismatch: %+v", c.ConfigPresets[0])
	}
	if c.ConfigPresets[1].Name != "Minimal" || c.ConfigPresets[1].URL != "http://example.org/minimal.ini" {
		t.Errorf("preset[1] mismatch: %+v", c.ConfigPresets[1])
	}

	t.Setenv("SUBNG_CONFIG_PRESETS", "   ")
	c, err = Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.ConfigPresets) != 2 {
		t.Fatalf("whitespace env wiped YAML presets: %+v", c.ConfigPresets)
	}

	t.Setenv("SUBNG_CONFIG_PRESETS", `[{"name":"EnvPreset","url":"https://env.example.com/preset.ini"}]`)
	c, err = Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.ConfigPresets) != 1 || c.ConfigPresets[0].Name != "EnvPreset" || c.ConfigPresets[0].URL != "https://env.example.com/preset.ini" {
		t.Fatalf("env override mismatch: %+v", c.ConfigPresets)
	}

	t.Setenv("SUBNG_CONFIG_PRESETS", `{not-valid-json`)
	if _, err := Load(path); err == nil {
		t.Fatal("expected error for invalid JSON in SUBNG_CONFIG_PRESETS")
	}

	t.Setenv("SUBNG_CONFIG_PRESETS", `{"name":"not-an-array"}`)
	if _, err := Load(path); err == nil {
		t.Fatal("expected error for non-array JSON in SUBNG_CONFIG_PRESETS")
	}

	t.Setenv("SUBNG_CONFIG_PRESETS", `null`)
	if _, err := Load(path); err == nil {
		t.Fatal("expected error for null JSON in SUBNG_CONFIG_PRESETS")
	}
}

func TestConfig_ValidatePresets(t *testing.T) {
	cfg := Default()
	cfg.ConfigPresets = []ConfigPreset{
		{Name: "  Primary  ", URL: "  https://example.com/primary.ini  "},
		{Name: "Secondary", URL: "http://example.org/secondary.ini"},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid presets failed validation: %v", err)
	}
	if cfg.ConfigPresets[0].Name != "  Primary  " || cfg.ConfigPresets[0].URL != "  https://example.com/primary.ini  " {
		t.Errorf("Validate mutated ConfigPresets: %+v", cfg.ConfigPresets[0])
	}

	cases := []struct {
		name    string
		presets []ConfigPreset
	}{
		{
			name:    "empty name",
			presets: []ConfigPreset{{Name: "   ", URL: "https://example.com/a.ini"}},
		},
		{
			name: "duplicate name",
			presets: []ConfigPreset{
				{Name: "Main", URL: "https://example.com/a.ini"},
				{Name: " Main ", URL: "https://example.com/b.ini"},
			},
		},
		{
			name:    "empty url",
			presets: []ConfigPreset{{Name: "Main", URL: "   "}},
		},
		{
			name:    "invalid url",
			presets: []ConfigPreset{{Name: "Main", URL: "://bad-url"}},
		},
		{
			name:    "non-http scheme",
			presets: []ConfigPreset{{Name: "Main", URL: "ftp://example.com/a.ini"}},
		},
		{
			name:    "missing host",
			presets: []ConfigPreset{{Name: "Main", URL: "https:///no-host.ini"}},
		},
		{
			name:    "port-only host",
			presets: []ConfigPreset{{Name: "Main", URL: "https://:8080/a.ini"}},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := Default()
			c.ConfigPresets = tc.presets
			if err := c.Validate(); err == nil {
				t.Fatalf("expected validation error for %s", tc.name)
			}
		})
	}
}
