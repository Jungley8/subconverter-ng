package config

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

var urlRegex = regexp.MustCompile(`[a-zA-Z][a-zA-Z0-9+.-]*://[^\s"'<>]+`)

// RedactString finds any HTTP/HTTPS URLs embedded within s and redacts their secrets.
func RedactString(s string) string {
	return urlRegex.ReplaceAllStringFunc(s, func(raw string) string {
		suffix := ""
		for len(raw) > 0 {
			last := raw[len(raw)-1]
			if last == ':' || last == ',' || last == '.' || last == ';' || last == ')' || last == ']' {
				suffix = string(last) + suffix
				raw = raw[:len(raw)-1]
			} else {
				break
			}
		}
		return RedactURL(raw) + suffix
	})
}

// RedactError returns an error whose message has secrets and tokens in URLs redacted.
func RedactError(err error) error {
	if err == nil {
		return nil
	}
	return errors.New(RedactString(err.Error()))
}

// RedactURL returns a display-safe form of a URL for logging. It masks all
// userinfo before '@', replaces every query-parameter value with "***",
// and redacts vmess:// and ssr:// payloads. Values without a scheme are treated
// as opaque and masked in the middle, so a stray secret never reaches the logs verbatim.
//
// It works on the raw string (not net/url) on purpose: round-tripping through
// url.URL re-encodes the "***" mask into an unreadable %2A%2A%2A.
func RedactURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	lower := strings.ToLower(raw)
	if strings.HasPrefix(lower, "vmess://") {
		return "vmess://***"
	}
	if strings.HasPrefix(lower, "ssr://") {
		return "ssr://***"
	}
	if !strings.Contains(raw, "://") {
		return maskMiddle(raw) // not a URL we can structurally parse
	}
	base, query := raw, ""
	if i := strings.IndexByte(raw, '?'); i >= 0 {
		base, query = raw[:i], raw[i+1:]
	}
	base = redactUserinfo(base)
	if query != "" {
		return base + "?" + maskQuery(query)
	}
	return base
}

// RedactSubURL is a stricter redaction for subscription-style links (insert_url
// sources), where the secret token may sit anywhere in the path or query — not
// just the userinfo/query. It keeps the scheme and host for recognisability and
// masks everything after the host.
func RedactSubURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	lower := strings.ToLower(raw)
	if strings.HasPrefix(lower, "vmess://") {
		return "vmess://***"
	}
	if strings.HasPrefix(lower, "ssr://") {
		return "ssr://***"
	}
	if !strings.Contains(raw, "://") {
		return maskMiddle(raw)
	}
	base := raw
	if i := strings.IndexAny(raw, "?#"); i >= 0 {
		base = raw[:i]
	}
	base = redactUserinfo(base)
	sep := strings.Index(base, "://")
	rest := base[sep+3:]
	if i := strings.IndexByte(rest, '/'); i >= 0 {
		if rest[i:] == "/" && len(base) == len(raw) { // bare trailing slash without query/fragment carries no secret
			return base[:sep+3] + rest[:i]
		}
		return base[:sep+3] + rest[:i] + "/***"
	}
	if len(base) < len(raw) { // had a query or fragment but no path
		return base + "/***"
	}
	return base
}

// redactUserinfo masks all credentials in a scheme://userinfo@host... prefix,
// replacing whatever is before the last '@' in the authority component with '***'.
// The authority component is terminated by the first '/', '?', or '#'.
func redactUserinfo(base string) string {
	sep := strings.Index(base, "://")
	if sep < 0 {
		return base
	}
	rest := base[sep+3:]
	end := len(rest)
	for i := 0; i < len(rest); i++ {
		if rest[i] == '/' || rest[i] == '?' || rest[i] == '#' {
			end = i
			break
		}
	}
	auth := rest[:end]
	at := strings.LastIndexByte(auth, '@')
	if at < 0 {
		return base
	}
	return base[:sep+3] + "***" + rest[at:]
}

// maskQuery replaces each query value with "***", preserving keys and order.
func maskQuery(raw string) string {
	if raw == "" {
		return ""
	}
	parts := strings.Split(raw, "&")
	for i, p := range parts {
		if p == "" {
			continue
		}
		if eq := strings.IndexByte(p, '='); eq >= 0 {
			parts[i] = p[:eq+1] + "***"
		}
	}
	return strings.Join(parts, "&")
}

// maskMiddle keeps a short prefix/suffix for recognisability and hides the rest.
func maskMiddle(s string) string {
	if len(s) <= 8 {
		return "***"
	}
	return s[:4] + "***" + s[len(s)-2:]
}

// Summary returns a multi-line, human-readable view of the effective config
// with secrets redacted (see RedactURL). It is meant for the startup banner;
// each line is indented two spaces and the block ends with a trailing newline.
func (c *Config) Summary() string {
	var b strings.Builder

	ua := c.Fetch.UserAgent
	if ua == "" {
		ua = "(built-in default)"
	}
	fmt.Fprintf(&b, "  listen:         %s\n", c.Listen)
	fmt.Fprintf(&b, "  user-agent:     %s\n", ua)

	if c.Fetch.Proxy != "" {
		fmt.Fprintf(&b, "  upstream proxy: %s\n", RedactURL(c.Fetch.Proxy))
	} else {
		b.WriteString("  upstream proxy: (none, honoring HTTP_PROXY)\n")
	}

	if c.Fetch.FlareSolverrURL != "" {
		fmt.Fprintf(&b, "  flaresolverr:   %s\n", RedactURL(c.Fetch.FlareSolverrURL))
	} else {
		b.WriteString("  flaresolverr:   (disabled)\n")
	}

	fmt.Fprintf(&b, "  fetch timeout:  %s\n", c.Fetch.Timeout)

	switch {
	case c.Fetch.CacheTTL < 0:
		b.WriteString("  fetch cache:    disabled\n")
	case c.Fetch.CacheTTL == 0:
		b.WriteString("  fetch cache:    300s (default)\n")
	default:
		fmt.Fprintf(&b, "  fetch cache:    %s\n", c.Fetch.CacheTTL)
	}

	if c.APIAccessToken != "" {
		b.WriteString("  api token:      configured\n")
	}

	if c.Fetch.AllowPrivateIPs {
		b.WriteString("  private ips:    allowed (SSRF protection off)\n")
	} else if len(c.Fetch.AllowPrivateCIDRs) > 0 {
		fmt.Fprintf(&b, "  private cidrs:  %s (SSRF allowlist)\n", strings.Join(c.Fetch.AllowPrivateCIDRs, ", "))
	}

	if c.RateLimit.Enabled {
		fmt.Fprintf(&b, "  rate limit:     %d/min, burst %d\n", c.RateLimit.RequestsPerMinute, c.RateLimit.Burst)
		if len(c.RateLimit.TrustedProxies) > 0 {
			fmt.Fprintf(&b, "  trusted proxies: %s\n", strings.Join(c.RateLimit.TrustedProxies, ", "))
		}
	} else {
		b.WriteString("  rate limit:     disabled\n")
	}

	if len(c.Insert.URLs) > 0 {
		pos := "append"
		if c.Insert.Prepend {
			pos = "prepend"
		}
		state := "enabled"
		if !c.Insert.Enabled {
			state = "off by default"
		}
		fmt.Fprintf(&b, "  insert urls:    %d (%s, %s)\n", len(c.Insert.URLs), state, pos)
		for _, u := range c.Insert.URLs {
			fmt.Fprintf(&b, "    - %s\n", RedactSubURL(u))
		}
	}

	if c.DefaultConfigURL != "" {
		fmt.Fprintf(&b, "  default config: %s\n", RedactURL(c.DefaultConfigURL))
	} else {
		b.WriteString("  default config: (none — &config= required per request)\n")
	}

	if len(c.ConfigPresets) > 0 {
		fmt.Fprintf(&b, "  config presets: %d\n", len(c.ConfigPresets))
		for _, p := range c.ConfigPresets {
			fmt.Fprintf(&b, "    - %s: %s\n", strings.TrimSpace(p.Name), RedactURL(p.URL))
		}
	}

	if c.Shortlink.Enabled {
		ttlDesc := "never"
		if c.Shortlink.DefaultTTL > 0 {
			ttlDesc = c.Shortlink.DefaultTTL.String()
		}
		maxEntries := c.Shortlink.MaxEntries
		if maxEntries == 0 {
			maxEntries = 1000
		}
		fmt.Fprintf(&b, "  shortlink:      enabled (prefix=%s, max=%d, ttl=%s, custom_key=%v)\n",
			c.Shortlink.NormalizedPathPrefix(), maxEntries, ttlDesc, c.Shortlink.AllowCustomKey)
		fmt.Fprintf(&b, "    store:        %s\n", c.Shortlink.StorePath)
		if strings.TrimSpace(c.Shortlink.BaseURL) != "" {
			fmt.Fprintf(&b, "    base url:     %s\n", RedactURL(c.Shortlink.BaseURL))
		}
		if c.Shortlink.AllowAnonymous && strings.TrimSpace(c.APIAccessToken) == "" {
			b.WriteString("    WARNING:      shortlink.allow_anonymous=true without api_access_token (anyone who can reach this server can create shortlinks; PUT/DELETE remain blocked)\n")
		}
	}

	return b.String()
}
