// Package server exposes the subconverter-compatible HTTP API. The MVP serves
// GET /sub?target=clash&url=...&config=..., mirroring tindy2013/subconverter's
// query interface so existing clients keep working unchanged.
package server

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Jungley8/subconverter-ng/internal/config"
	"github.com/Jungley8/subconverter-ng/internal/convert"
	"github.com/Jungley8/subconverter-ng/internal/fetch"
	"github.com/Jungley8/subconverter-ng/internal/generator"
	"github.com/Jungley8/subconverter-ng/internal/ratelimit"
	"github.com/Jungley8/subconverter-ng/internal/web"
	"golang.org/x/sync/singleflight"
)

// Server wires the HTTP handlers to the application config.
type Server struct {
	cfg          *config.Config
	version      string              // build version, surfaced by GET /version; "dev" when unset
	cache        *fetch.Cache        // shared across requests so the TTL cache survives; nil when caching disabled
	group        *singleflight.Group // shared singleflight request deduplicator across requests
	limiter      *ratelimit.Limiter  // shared per-IP rate limiter across endpoints; nil when disabled
	trustedCIDRs []netip.Prefix
	trustedIPs   []netip.Addr
}

func New(cfg *config.Config) *Server {
	s := &Server{
		cfg:     cfg,
		version: "dev",
		group:   new(singleflight.Group),
	}
	if cfg.RateLimit.Enabled {
		s.limiter = ratelimit.New(cfg.RateLimit.RequestsPerMinute, cfg.RateLimit.Burst)
	}
	// A shared cache lives on the Server so repeated /sub requests reuse cached
	// ruleset/subscription fetches. CacheTTL < 0 disables caching entirely.
	if cfg.Fetch.CacheTTL >= 0 {
		ttl := cfg.Fetch.CacheTTL // 0 => NewCache applies the default
		s.cache = fetch.NewCache(ttl)
	}
	for _, raw := range cfg.RateLimit.TrustedProxies {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if prefix, err := netip.ParsePrefix(raw); err == nil {
			s.trustedCIDRs = append(s.trustedCIDRs, prefix)
		} else if addr, err := netip.ParseAddr(raw); err == nil {
			s.trustedIPs = append(s.trustedIPs, addr)
		} else {
			// Fail-closed on invalid configuration per Pre-v1.0 architecture rules
			panic(fmt.Sprintf("server: invalid trusted_proxies entry %q", raw))
		}
	}
	return s
}

// WithVersion sets the build version reported by GET /version. Returns the
// receiver for chaining: server.New(cfg).WithVersion(v).Handler().
func (s *Server) WithVersion(v string) *Server {
	if v != "" {
		s.version = v
	}
	return s
}

// Handler returns the root mux.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/sub", s.authenticate(s.rateLimit(http.HandlerFunc(s.handleSub))))
	mux.Handle("/flushcache", s.authenticate(s.rateLimit(http.HandlerFunc(s.handleFlushCache))))
	mux.HandleFunc("/version", s.handleVersion)
	mux.HandleFunc("/healthz", s.handleHealthz)
	mux.HandleFunc("/readyz", s.handleReadyz)
	mux.HandleFunc("/config-presets", s.handleConfigPresets)
	mux.Handle("/", web.Handler())
	return s.logging(mux)
}

// authenticate checks optional API token authorization.
func (s *Server) authenticate(next http.Handler) http.Handler {
	if s.cfg.APIAccessToken == "" {
		return next
	}
	expected := []byte(s.cfg.APIAccessToken)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := r.URL.Query().Get("token")
		if token == "" {
			if auth := r.Header.Get("Authorization"); auth != "" {
				if strings.HasPrefix(strings.ToLower(auth), "bearer ") {
					token = strings.TrimSpace(auth[7:])
				} else {
					token = strings.TrimSpace(auth)
				}
			}
		}
		if token == "" {
			token = r.Header.Get("X-API-Token")
		}

		if token == "" || subtle.ConstantTimeCompare([]byte(token), expected) != 1 {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte("unauthorized: invalid or missing API token\n"))
			return
		}
		next.ServeHTTP(w, r)
	})
}

// rateLimit wraps next with per-client-IP token-bucket rate limiting. When the
// limiter is disabled in config it returns next unchanged (no-op pass-through).
func (s *Server) rateLimit(next http.Handler) http.Handler {
	if s.limiter == nil {
		return next
	}
	rl := s.cfg.RateLimit
	// Retry-After advertises the worst-case wait for one token to refill.
	retryAfter := "1"
	if rl.RequestsPerMinute > 0 {
		if secs := 60 / rl.RequestsPerMinute; secs > 1 {
			retryAfter = strconv.Itoa(secs)
		}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.limiter.Allow(s.clientIP(r)) {
			w.Header().Set("Retry-After", retryAfter)
			http.Error(w, "rate limit exceeded", http.StatusTooManyRequests)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// isTrustedProxy reports whether host is within configured trusted reverse proxy IPs/subnets.
func (s *Server) isTrustedProxy(host string) bool {
	if len(s.trustedCIDRs) == 0 && len(s.trustedIPs) == 0 {
		return false
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	for _, ip := range s.trustedIPs {
		if ip.Unmap() == addr {
			return true
		}
	}
	for _, cidr := range s.trustedCIDRs {
		if cidr.Contains(addr) {
			return true
		}
	}
	return false
}

// clientIP derives the originating client IP. Reverse-proxy headers (X-Forwarded-For,
// X-Real-IP) are honoured ONLY when the connection comes from a configured trusted proxy;
// otherwise the connection's direct remote host is used to prevent header spoofing.
func (s *Server) clientIP(r *http.Request) string {
	remoteHost, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		remoteHost = r.RemoteAddr
	}

	if s.isTrustedProxy(remoteHost) {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			first := strings.TrimSpace(strings.SplitN(xff, ",", 2)[0])
			if first != "" {
				return first
			}
		}
		if xrip := strings.TrimSpace(r.Header.Get("X-Real-IP")); xrip != "" {
			return xrip
		}
	}
	return remoteHost
}

// handleFlushCache clears the shared fetch cache.
func (s *Server) handleFlushCache(w http.ResponseWriter, r *http.Request) {
	if s.cache != nil {
		s.cache.Flush()
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write([]byte("cache flushed\n"))
}

func (s *Server) handleVersion(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write([]byte("subconverter-ng " + s.version + "\n"))
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write([]byte("ok\n"))
}

func (s *Server) handleReadyz(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write([]byte("ready\n"))
}

func (s *Server) handleConfigPresets(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	presets := make([]config.ConfigPreset, 0, len(s.cfg.ConfigPresets))
	for _, p := range s.cfg.ConfigPresets {
		presets = append(presets, config.ConfigPreset{
			Name: strings.TrimSpace(p.Name),
			URL:  strings.TrimSpace(p.URL),
		})
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	_ = json.NewEncoder(w).Encode(presets)
}

func (s *Server) handleSub(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()

	target := q.Get("target")
	if target == "" {
		target = "clash"
	}
	// Early target validation: reject unknown names and malformed versions
	// (e.g. "singbox/abc") before any fetch work happens. Parsing also makes the
	// conflict checks below case-insensitive, as target names are everywhere
	// else (NormalizeTarget).
	name, ver, err := convert.ParseTarget(target)
	if err != nil {
		http.Error(w, "invalid target: "+err.Error(), http.StatusBadRequest)
		return
	}
	// &template= renders a full sing-box config, so it pins the target. An
	// explicitly conflicting target= is a user error — fail closed with a 400
	// instead of silently overriding (CLI behaves the same way).
	template := strings.TrimSpace(q.Get("template"))
	if template != "" {
		if explicit := q.Get("target"); explicit != "" && name != convert.TargetSingbox {
			http.Error(w, fmt.Sprintf("target=%s conflicts with template= (template output is always sing-box); drop the target param or use singbox", explicit), http.StatusBadRequest)
			return
		}
		target, name, ver = convert.TargetSingbox, convert.TargetSingbox, nil
	}

	rawURL := q.Get("url")
	if rawURL == "" {
		http.Error(w, "missing required parameter: url", http.StatusBadRequest)
		return
	}

	// &flushcache=1 clears the whole shared cache before serving this request.
	if boolParam(q.Get("flushcache"), false) && s.cache != nil {
		s.cache.Flush()
	}

	// &nocache=1 bypasses the cache for this request only. We do that by giving
	// this per-request client a disabled cache (CacheTTL < 0) instead of the
	// shared one.
	noCache := boolParam(q.Get("nocache"), false)

	// Build a fetch client, allowing a per-request &proxy= override of the
	// configured upstream proxy. The shared cache is injected so cached
	// ruleset/subscription fetches persist across requests; its key covers the
	// UA and the proxy as well as the URL, so one caller's egress can never
	// answer another caller's request (see fetch.Client.cacheKey).
	// UA precedence: explicit &ua= > configured user_agent. An empty result
	// keeps current behaviour: fetch.New fills in its default.
	uaOverride := strings.TrimSpace(q.Get("ua")) != ""
	resolvedUA := firstNonEmpty(strings.TrimSpace(q.Get("ua")), s.cfg.Fetch.UserAgent)
	userProxy := q.Get("proxy")
	if userProxy != "" && !s.cfg.Fetch.AllowPrivateIPs {
		if err := fetch.ValidateProxyURL(userProxy, false, s.cfg.Fetch.PrivateCIDRs()); err != nil {
			http.Error(w, "invalid proxy parameter: "+config.RedactString(err.Error()), http.StatusBadRequest)
			return
		}
	}

	opts := fetch.Options{
		UserAgent:         resolvedUA,
		Proxy:             firstNonEmpty(userProxy, s.cfg.Fetch.Proxy),
		TrustedProxy:      s.cfg.Fetch.Proxy,
		FlareSolverrURL:   s.cfg.Fetch.FlareSolverrURL,
		Timeout:           s.cfg.Fetch.Timeout,
		AllowPrivateIPs:   s.cfg.Fetch.AllowPrivateIPs,
		AllowPrivateCIDRs: s.cfg.Fetch.PrivateCIDRs(),
		Group:             s.group,
	}
	// A request-supplied UA means content tailored to that UA, and the UA is an
	// unbounded key space: caching it lets anyone mint cache entries until every
	// real one is evicted, so those requests skip the shared cache entirely.
	// Clients that want caching set user_agent in the server config instead.
	if noCache || uaOverride || s.cache == nil {
		opts.CacheTTL = -1 // disable caching for this request
	} else {
		opts.Cache = s.cache
		opts.CacheTTL = s.cfg.Fetch.CacheTTL
	}
	client, err := fetch.New(opts)
	if err != nil {
		http.Error(w, "fetch client: "+config.RedactString(err.Error()), http.StatusBadRequest)
		return
	}

	// insert_url: the &insert= param overrides the server default
	// (cfg.Insert.Enabled). When enabled and the server has insert URLs
	// configured, they are merged into the conversion (prepended by default).
	var insertURLs []string
	if boolParam(q.Get("insert"), s.cfg.Insert.Enabled) {
		insertURLs = s.cfg.Insert.URLs
	}

	// &include= / &exclude= (aliases include_remarks / exclude_remarks):
	// per-request node-name regex filters. When present they override the
	// external config's include_remarks / exclude_remarks. The spec is ONE
	// regex — alternation stays inside it, e.g. (?i)(弃用)|(到期)|(官网).
	includeRe, err := convert.CompileRemarks(firstNonEmpty(q.Get("include"), q.Get("include_remarks")))
	if err != nil {
		writeUserError(w, err)
		return
	}
	excludeRe, err := convert.CompileRemarks(firstNonEmpty(q.Get("exclude"), q.Get("exclude_remarks")))
	if err != nil {
		writeUserError(w, err)
		return
	}

	// &provider=true (target=clash only): emit proxy-providers instead of
	// inlined proxies. Fail closed on conflicting params instead of silently
	// overriding: template= renders sing-box JSON, and an explicitly non-clash
	// target= cannot carry providers.
	provider := boolParam(q.Get("provider"), false)
	if provider {
		if template != "" {
			http.Error(w, "provider=true conflicts with template= (template output is always sing-box)", http.StatusBadRequest)
			return
		}
		if explicit := q.Get("target"); explicit != "" && name != convert.TargetClash {
			http.Error(w, fmt.Sprintf("provider=true is only available with target=clash (got target=%s)", explicit), http.StatusBadRequest)
			return
		}
		target, name, ver = convert.TargetClash, convert.TargetClash, nil
	}
	// &provider_interval=: proxy-provider update interval in seconds (provider
	// mode only). Deliberately not &interval=: that one already means the
	// client subscription interval in hours (Profile-Update-Interval), and
	// reusing it here would silently refresh providers every few seconds.
	providerInterval := 0
	if provider {
		if v := q.Get("provider_interval"); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n <= 0 {
				http.Error(w, fmt.Sprintf("invalid provider_interval %q: want a positive integer of seconds", v), http.StatusBadRequest)
				return
			}
			providerInterval = n
		}
	}

	req := convert.Request{
		Target:        target,
		SubURLs:       splitURLs(rawURL),
		ConfigURL:     firstNonEmpty(q.Get("config"), s.cfg.DefaultConfigURL),
		Template:      template,
		InsertURLs:    insertURLs,
		InsertPrepend: s.cfg.Insert.Prepend,
		Gen: generator.Options{
			Sort:           boolParam(q.Get("sort"), false),
			UDP:            boolParam(q.Get("udp"), false),
			TFO:            boolParam(q.Get("tfo"), false),
			SkipCertVerify: boolParam(q.Get("scv"), false),
			// expand=true (default) inlines every rule; expand=false emits
			// rule-providers instead.
			UseRuleProviders: !boolParam(q.Get("expand"), true),
			Dedup:            boolParam(q.Get("dedup"), false),
			FilterDeprecated: boolParam(q.Get("fdn"), false),
			AppendType:       boolParam(q.Get("append_type"), false),
			ListOnly:         boolParam(q.Get("list"), false),
			Tailscale:        boolParam(q.Get("tailscale"), false),
			ExcludeProtocols: parseProtocolParams(q),
		},
		// Emoji tribools (nil when the param is absent) resolved in convert.
		Emoji:       boolTri(q.Get("emoji")),
		AddEmoji:    boolTri(q.Get("add_emoji")),
		RemoveEmoji: boolTri(q.Get("remove_emoji")),
		NoCache:     noCache,

		// Per-request remarks filters (&include= / &exclude=).
		IncludeRemarks: includeRe,
		ExcludeRemarks: excludeRe,

		// Provider mode (&provider=true) + provider fetch params.
		Provider:         provider,
		ProviderInterval: providerInterval,
		UserAgent:        resolvedUA,
	}

	out, diag, err := convert.Run(r.Context(), client, req)
	if err != nil {
		slog.Error("convert failed", "error", config.RedactString(err.Error()))
		writeUserError(w, err)
		return
	}
	// Log the canonical target name, with the major.minor version when the
	// client asked for one (e.g. "singbox/1.3").
	display := name
	if ver != nil {
		display = fmt.Sprintf("%s/%d.%d", name, ver.Major, ver.Minor)
	}
	slog.Info("converted subscription",
		"target", display,
		"nodes", diag.NodeCount,
		"unparsed_lines", len(diag.SkippedLines),
		"duplicates", diag.Duplicates,
		"deprecated", diag.Deprecated,
		"filtered_remarks", diag.Filtered,
		"excluded_protocols", diag.ExcludedProtocols,
		"unsupported_nodes", len(diag.SkippedNodes),
		"empty_groups", len(diag.EmptyGroups),
		"dropped_rules", len(diag.SkippedRules),
	)
	if len(diag.SkippedRules) > 0 {
		slog.Info("dropped rules (unsupported type)", "rules", strings.Join(diag.SkippedRules, ", "))
	}
	if len(diag.SkippedNodes) > 0 {
		slog.Info("nodes unsupported by target", "target", display, "nodes", strings.Join(diag.SkippedNodes, ", "))
	}

	// &check=true turns the response into a JSON report of what the conversion
	// did instead of the config itself. See writeCheckReport.
	if boolParam(q.Get("check"), false) {
		writeCheckReport(w, diag, display, provider, len(out))
		return
	}

	// Content-Type varies by target (YAML for clash, JSON for sing-box, plain
	// text for surge/quanx/loon/v2ray). The generator reports the right one.
	contentType := diag.ContentType
	if contentType == "" {
		contentType = "text/yaml; charset=utf-8"
	}
	w.Header().Set("Content-Type", contentType)

	// &interval=<hours> overrides the client's profile auto-update interval.
	updateInterval := "24"
	if iv := q.Get("interval"); iv != "" {
		if n, err := strconv.Atoi(strings.TrimSpace(iv)); err == nil && n > 0 {
			updateInterval = strconv.Itoa(n)
		}
	}
	w.Header().Set("Profile-Update-Interval", updateInterval)

	// &filename=<name> sets the download filename clients save the profile as.
	if fn := strings.TrimSpace(q.Get("filename")); fn != "" {
		w.Header().Set("Content-Disposition", "attachment; filename=\""+sanitizeFilename(fn)+"\"")
	}

	// Pass through the airport's traffic/expiry metadata so Clash clients can
	// display it.
	if diag.SubscriptionUserinfo != "" {
		w.Header().Set("Subscription-Userinfo", diag.SubscriptionUserinfo)
	}
	_, _ = w.Write(out)
}

// checkReport is the &check=true response: what one conversion did, in a shape
// a client or a shell pipeline can read.
type checkReport struct {
	Target               string   `json:"target"`
	ContentType          string   `json:"content_type"`
	OutputBytes          int      `json:"output_bytes"`
	Provider             bool     `json:"provider"`
	Nodes                int      `json:"nodes"`
	SkippedLines         int      `json:"skipped_lines"`
	UnsupportedNodes     []string `json:"unsupported_nodes"`
	EmptyGroups          []string `json:"empty_groups"`
	DroppedRules         []string `json:"dropped_rules"`
	Duplicates           int      `json:"duplicates"`
	Deprecated           int      `json:"deprecated"`
	FilteredRemarks      int      `json:"filtered_remarks"`
	ExcludedProtocols    int      `json:"excluded_protocols"`
	SubscriptionUserinfo string   `json:"subscription_userinfo,omitempty"`
}

// writeCheckReport answers &check=true with the conversion diagnostics as JSON.
// It exists for "the profile imported, but something is missing": the report
// names the groups that matched no node, the rules the target cannot express,
// and the nodes it dropped.
//
// Skipped subscription lines are counted, never echoed. They are usually
// malformed share links, and a malformed share link still contains a password.
func writeCheckReport(w http.ResponseWriter, diag *convert.Diagnostics, display string, provider bool, outputBytes int) {
	contentType := diag.ContentType
	if contentType == "" {
		contentType = "text/yaml; charset=utf-8"
	}
	report := checkReport{
		Target:               display,
		ContentType:          contentType,
		OutputBytes:          outputBytes,
		Provider:             provider,
		Nodes:                diag.NodeCount,
		SkippedLines:         len(diag.SkippedLines),
		UnsupportedNodes:     nonNil(diag.SkippedNodes),
		EmptyGroups:          nonNil(diag.EmptyGroups),
		DroppedRules:         nonNil(diag.SkippedRules),
		Duplicates:           diag.Duplicates,
		Deprecated:           diag.Deprecated,
		FilteredRemarks:      diag.Filtered,
		ExcludedProtocols:    diag.ExcludedProtocols,
		SubscriptionUserinfo: diag.SubscriptionUserinfo,
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(report)
}

// nonNil keeps empty lists as [] in JSON instead of null, so consumers can
// range over them without a nil check.
func nonNil(v []string) []string {
	if v == nil {
		return []string{}
	}
	return v
}

// writeUserError renders a conversion failure with the HTTP status that matches
// who can fix it: 400 when the request itself is wrong (unknown target, provider
// mode without a subscription URL, unusable template), 422 when the request is
// well-formed but the subscription yielded no nodes, 424 when an upstream fetch
// failed. Blaming a 424 on a bad parameter sends the user to debug the wrong
// side.
//
// 4xx is deliberate: reverse proxies such as Cloudflare replace 5xx bodies with
// their own error page, hiding the diagnostic.
func writeUserError(w http.ResponseWriter, err error) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	redactedMsg := config.RedactString(err.Error())
	if errors.Is(err, convert.ErrBadRequest) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = fmt.Fprintf(w, "# subconverter-ng: 请求参数有误 / invalid request\n# %s\n", redactedMsg)
		return
	}
	if errors.Is(err, convert.ErrNoNodes) {
		w.WriteHeader(http.StatusUnprocessableEntity)
		_, _ = fmt.Fprintf(w, "# subconverter-ng: %s\n# 订阅无可用节点，请检查订阅链接或订阅内容是否有效。\n", redactedMsg)
		return
	}
	w.WriteHeader(http.StatusFailedDependency)
	_, _ = fmt.Fprintf(w, "# subconverter-ng: 转换失败 / conversion failed\n# %s\n", redactedMsg)
}

// parseProtocolParams extracts excluded protocols from query parameters,
// supporting common aliases (&exclude_protocol=, &exclude_protocols=, &exclude_types=, etc.).
func parseProtocolParams(q url.Values) []string {
	keys := []string{
		"exclude_protocol", "exclude_protocols",
		"exclude-protocol", "exclude-protocols",
		"exclude_type", "exclude_types",
		"exclude-type", "exclude-types",
		"filter_protocol", "filter_protocols",
		"filter-protocol", "filter-protocols",
		"filter_type", "filter_types",
		"filter-type", "filter-types",
	}
	var raw []string
	for _, k := range keys {
		if vals, ok := q[k]; ok {
			raw = append(raw, vals...)
		}
	}
	return generator.ParseProtocols(raw...)
}

// splitURLs splits the &url= value on the "|" multi-subscription separator.
func splitURLs(raw string) []string {
	var out []string
	for _, u := range strings.Split(raw, "|") {
		if u = strings.TrimSpace(u); u != "" {
			out = append(out, u)
		}
	}
	return out
}

// boolTri parses an optional boolean query param into a tribool: nil when the
// param is absent/unrecognised, else a pointer to the parsed value.
func boolTri(v string) *bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "true", "1", "yes", "on":
		b := true
		return &b
	case "false", "0", "no", "off":
		b := false
		return &b
	}
	return nil
}

func boolParam(v string, def bool) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "true", "1", "yes", "on":
		return true
	case "false", "0", "no", "off":
		return false
	}
	return def
}

// sanitizeFilename strips characters that could break (or inject into) the
// Content-Disposition header.
func sanitizeFilename(s string) string {
	return strings.Map(func(r rune) rune {
		switch r {
		case '"', '\\', '\r', '\n', '/':
			return -1
		}
		return r
	}, s)
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

func (s *Server) logging(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		slog.Info("http request",
			"method", r.Method,
			"path", r.URL.Path,
			"status", rec.status,
			"duration_ms", time.Since(start).Milliseconds(),
			"client_ip", s.clientIP(r),
		)
	})
}
