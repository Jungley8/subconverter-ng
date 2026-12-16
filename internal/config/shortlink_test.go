package config

import (
	"strings"
	"testing"
	"time"
)

func TestShortlinkValidate(t *testing.T) {
	t.Run("disabled by default is valid", func(t *testing.T) {
		cfg := Default()
		if err := cfg.Validate(); err != nil {
			t.Fatalf("Default().Validate() = %v, want nil", err)
		}
		if cfg.Shortlink.Enabled {
			t.Error("Shortlink.Enabled should be false by default")
		}
		if cfg.Shortlink.PathPrefix != "/s/" {
			t.Errorf("Shortlink.PathPrefix = %q, want /s/", cfg.Shortlink.PathPrefix)
		}
		if cfg.Shortlink.MaxEntries != 1000 {
			t.Errorf("Shortlink.MaxEntries = %d, want 1000", cfg.Shortlink.MaxEntries)
		}
	})

	t.Run("enabled requires store_path", func(t *testing.T) {
		cfg := Default()
		cfg.APIAccessToken = "secret"
		cfg.Shortlink.Enabled = true
		cfg.Shortlink.StorePath = ""
		if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "store_path") {
			t.Fatalf("Validate() = %v, want store_path error", err)
		}
	})

	t.Run("enabled fail-closed without token or allow_anonymous", func(t *testing.T) {
		cfg := Default()
		cfg.Shortlink.Enabled = true
		cfg.Shortlink.StorePath = "/tmp/shortlinks.json"
		if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "allow_anonymous") {
			t.Fatalf("Validate() = %v, want allow_anonymous error", err)
		}

		cfg.Shortlink.AllowAnonymous = true
		if err := cfg.Validate(); err != nil {
			t.Fatalf("Validate() with allow_anonymous=true = %v, want nil", err)
		}
	})

	t.Run("enabled with token succeeds", func(t *testing.T) {
		cfg := Default()
		cfg.APIAccessToken = "secret"
		cfg.Shortlink.Enabled = true
		cfg.Shortlink.StorePath = "/tmp/shortlinks.json"
		cfg.Shortlink.BaseURL = "https://s.example.com"
		cfg.Shortlink.PathPrefix = "/"
		if err := cfg.Validate(); err != nil {
			t.Fatalf("Validate() = %v, want nil", err)
		}
	})

	t.Run("invalid base_url rejected", func(t *testing.T) {
		for _, bad := range []string{
			"ftp" + "://example.com",
			"https://",
			"https://s.example.com" + "?a=1",
			"https://s.example.com" + "#frag",
			"https://user:pass@s.example.com",
		} {
			cfg := Default()
			cfg.Shortlink.BaseURL = bad
			if err := cfg.Validate(); err == nil {
				t.Errorf("Validate() with base_url=%q succeeded, want error", bad)
			}
		}
	})

	t.Run("path_prefix normalization and validation", func(t *testing.T) {
		for _, good := range []string{"/", "/s/", "s", "/go", "/l/v1/"} {
			cfg := Default()
			cfg.Shortlink.PathPrefix = good
			if err := cfg.Validate(); err != nil {
				t.Errorf("Validate() with path_prefix=%q = %v, want nil", good, err)
			}
		}
		for _, bad := range []string{
			"/sub/",
			"/sub",
			"/short/",
			"/short-config/",
			"/flushcache/",
			"/version/",
			"/healthz/",
			"/readyz/",
			"/config-presets/",
			"/s/../x/",
			"/s?foo=1/",
			"/s with space/",
			"/a.b/",
		} {
			cfg := Default()
			cfg.Shortlink.PathPrefix = bad
			if err := cfg.Validate(); err == nil {
				t.Errorf("Validate() with path_prefix=%q succeeded, want error", bad)
			}
		}
	})

	t.Run("negative or excessive max_entries or default_ttl rejected", func(t *testing.T) {
		cfg := Default()
		cfg.Shortlink.MaxEntries = -1
		if err := cfg.Validate(); err == nil {
			t.Error("expected error for negative max_entries")
		}
		cfg = Default()
		cfg.Shortlink.MaxEntries = MaxShortlinkEntries + 1
		if err := cfg.Validate(); err == nil {
			t.Error("expected error for max_entries exceeding MaxShortlinkEntries")
		}
		cfg = Default()
		cfg.Shortlink.DefaultTTL = -time.Second
		if err := cfg.Validate(); err == nil {
			t.Error("expected error for negative default_ttl")
		}
		cfg = Default()
		cfg.Shortlink.DefaultTTL = MaxShortlinkTTL + time.Second
		if err := cfg.Validate(); err == nil {
			t.Error("expected error for default_ttl exceeding MaxShortlinkTTL")
		}
	})

	t.Run("ParseShortlinkTTL handles days and rejects overflow", func(t *testing.T) {
		for _, tc := range []struct {
			in   string
			want time.Duration
			bad  bool
		}{
			{"0", 0, false},
			{"0s", 0, false},
			{"24h", 24 * time.Hour, false},
			{"7d", 7 * 24 * time.Hour, false},
			{"36500d", 36500 * 24 * time.Hour, false},
			{"36501d", 0, true},
			{"106752d", 0, true},
			{"999999999d", 0, true},
			{"-1h", 0, true},
			{"-2d", 0, true},
			{"abc", 0, true},
		} {
			got, err := ParseShortlinkTTL(tc.in)
			if tc.bad {
				if err == nil {
					t.Errorf("ParseShortlinkTTL(%q) succeeded, want error", tc.in)
				}
				continue
			}
			if err != nil || got != tc.want {
				t.Errorf("ParseShortlinkTTL(%q) = (%v, %v), want (%v, nil)", tc.in, got, err, tc.want)
			}
		}
	})
}

func TestShortlinkEnvOverrides(t *testing.T) {
	t.Run("valid env vars", func(t *testing.T) {
		t.Setenv("SUBNG_API_ACCESS_TOKEN", "tok123")
		t.Setenv("SUBNG_SHORTLINK_ENABLED", "true")
		t.Setenv("SUBNG_SHORTLINK_STORE_PATH", "/data/shortlinks.json")
		t.Setenv("SUBNG_SHORTLINK_BASE_URL", "https://s.example.com")
		t.Setenv("SUBNG_SHORTLINK_PATH_PREFIX", "go")
		t.Setenv("SUBNG_SHORTLINK_ALLOW_CUSTOM_KEY", "false")
		t.Setenv("SUBNG_SHORTLINK_ALLOW_ANONYMOUS", "true")
		t.Setenv("SUBNG_SHORTLINK_MAX_ENTRIES", "500")
		t.Setenv("SUBNG_SHORTLINK_DEFAULT_TTL", "7d")

		cfg, err := Load("")
		if err != nil {
			t.Fatalf("Load() = %v", err)
		}
		if !cfg.Shortlink.Enabled ||
			cfg.Shortlink.StorePath != "/data/shortlinks.json" ||
			cfg.Shortlink.BaseURL != "https://s.example.com" ||
			cfg.Shortlink.PathPrefix != "/go/" ||
			cfg.Shortlink.AllowCustomKey != false ||
			cfg.Shortlink.AllowAnonymous != true ||
			cfg.Shortlink.MaxEntries != 500 ||
			cfg.Shortlink.DefaultTTL != 7*24*time.Hour {
			t.Fatalf("unexpected shortlink config: %+v", cfg.Shortlink)
		}
	})

	t.Run("invalid env vars return error", func(t *testing.T) {
		cases := []struct {
			key string
			val string
		}{
			{"SUBNG_SHORTLINK_ENABLED", "notabool"},
			{"SUBNG_SHORTLINK_ALLOW_CUSTOM_KEY", "nope"},
			{"SUBNG_SHORTLINK_ALLOW_ANONYMOUS", "maybe"},
			{"SUBNG_SHORTLINK_MAX_ENTRIES", "abc"},
			{"SUBNG_SHORTLINK_DEFAULT_TTL", "forever"},
			{"SUBNG_SHORTLINK_DEFAULT_TTL", "106752d"},
		}
		for _, tc := range cases {
			t.Run(tc.key, func(t *testing.T) {
				t.Setenv(tc.key, tc.val)
				if _, err := Load(""); err == nil {
					t.Errorf("Load() with %s=%q succeeded, want error", tc.key, tc.val)
				}
			})
		}
	})
}

func TestSummaryShortlink(t *testing.T) {
	cfg := Default()
	if strings.Contains(cfg.Summary(), "shortlink:") {
		t.Fatal("disabled shortlink should not appear in Summary")
	}

	cfg.Shortlink.Enabled = true
	cfg.Shortlink.StorePath = "/data/shortlinks.json"
	cfg.Shortlink.BaseURL = "https://s.example.com"
	cfg.Shortlink.PathPrefix = "/"
	cfg.Shortlink.AllowAnonymous = true
	cfg.Shortlink.DefaultTTL = 48 * time.Hour

	out := cfg.Summary()
	for _, want := range []string{
		"shortlink:      enabled (prefix=/, max=1000, ttl=48h0m0s, custom_key=true)",
		"store:        /data/shortlinks.json",
		"base url:     https://s.example.com",
		"WARNING:",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("Summary missing %q:\n%s", want, out)
		}
	}
}
