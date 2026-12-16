package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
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
	"github.com/Jungley8/subconverter-ng/internal/matcher"
	"github.com/Jungley8/subconverter-ng/internal/parser"
	"github.com/Jungley8/subconverter-ng/internal/shortlink"
)

const (
	maxShortlinkBodyBytes = 16 * 1024
	maxUserAgentBytes     = 256
)

func (s *Server) WithShortlink(store shortlink.Store) *Server {
	s.shortlinks = store
	return s
}

func (s *Server) shortlinkEnabled() bool {
	return s.cfg.Shortlink.Enabled && s.shortlinks != nil
}

func (s *Server) shortlinkPrefix() string {
	return s.cfg.Shortlink.NormalizedPathPrefix()
}

type subParams struct {
	target           string
	name             string
	ver              *generator.Version
	template         string
	subURLs          []string
	configURL        string
	resolvedUA       string
	uaOverride       bool
	userProxy        string
	includeRe        []*matcher.Matcher
	excludeRe        []*matcher.Matcher
	provider         bool
	providerInterval int
}

func (s *Server) validateSubParams(q url.Values, precheckTargetSSRF bool) (*subParams, error) {
	target := q.Get("target")
	if target == "" {
		target = "clash"
	}
	name, ver, err := convert.ParseTarget(target)
	if err != nil {
		return nil, fmt.Errorf("invalid target: %w", err)
	}
	if !convert.IsSupportedTarget(name) {
		return nil, fmt.Errorf("invalid request: unsupported target %q (supported: %s)", name, convert.SupportedTargetsList())
	}

	template := strings.TrimSpace(q.Get("template"))
	if template != "" {
		if explicit := q.Get("target"); explicit != "" && name != convert.TargetSingbox {
			return nil, fmt.Errorf("target=%s conflicts with template= (template output is always sing-box); drop the target param or use singbox", explicit)
		}
		target, name, ver = convert.TargetSingbox, convert.TargetSingbox, nil
		if precheckTargetSSRF {
			if err := validateHTTPTargetURL(template, s.cfg.Fetch.AllowPrivateIPs, s.cfg.Fetch.PrivateCIDRs()); err != nil {
				return nil, fmt.Errorf("invalid template parameter: %s", config.RedactString(err.Error()))
			}
		}
	}

	rawURL := q.Get("url")
	subURLs := splitURLs(rawURL)
	if len(subURLs) == 0 {
		return nil, errors.New("missing required parameter: url")
	}

	uaRaw := strings.TrimSpace(q.Get("ua"))
	if len(uaRaw) > maxUserAgentBytes {
		return nil, fmt.Errorf("invalid ua parameter: exceeds %d bytes", maxUserAgentBytes)
	}
	if strings.ContainsAny(uaRaw, "\r\n") {
		return nil, errors.New("invalid ua parameter: must not contain control characters")
	}
	uaOverride := uaRaw != ""
	resolvedUA := firstNonEmpty(uaRaw, s.cfg.Fetch.UserAgent)

	userProxy := strings.TrimSpace(q.Get("proxy"))
	if userProxy != "" {
		if !s.cfg.Fetch.AllowPrivateIPs {
			if err := fetch.ValidateProxyURL(userProxy, false, s.cfg.Fetch.PrivateCIDRs()); err != nil {
				return nil, fmt.Errorf("invalid proxy parameter: %s", config.RedactString(err.Error()))
			}
		} else if precheckTargetSSRF {
			if err := validateProxyScheme(userProxy); err != nil {
				return nil, fmt.Errorf("invalid proxy parameter: %s", config.RedactString(err.Error()))
			}
		}
	}

	cfgURL := strings.TrimSpace(q.Get("config"))
	if cfgURL != "" && precheckTargetSSRF {
		if err := validateHTTPTargetURL(cfgURL, s.cfg.Fetch.AllowPrivateIPs, s.cfg.Fetch.PrivateCIDRs()); err != nil {
			return nil, fmt.Errorf("invalid config parameter: %s", config.RedactString(err.Error()))
		}
	}

	includeRe, err := convert.CompileRemarks(firstNonEmpty(q.Get("include"), q.Get("include_remarks")))
	if err != nil {
		return nil, err
	}
	excludeRe, err := convert.CompileRemarks(firstNonEmpty(q.Get("exclude"), q.Get("exclude_remarks")))
	if err != nil {
		return nil, err
	}

	provider := boolParam(q.Get("provider"), false)
	providerInterval := 0
	if provider {
		if template != "" {
			return nil, errors.New("provider=true conflicts with template= (template output is always sing-box)")
		}
		if explicit := q.Get("target"); explicit != "" && name != convert.TargetClash {
			return nil, fmt.Errorf("provider=true is only available with target=clash (got target=%s)", explicit)
		}
		target, name, ver = convert.TargetClash, convert.TargetClash, nil
		if v := q.Get("provider_interval"); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n <= 0 {
				return nil, fmt.Errorf("invalid provider_interval %q: want a positive integer of seconds", v)
			}
			providerInterval = n
		}
		if len(includeRe) > 0 {
			if _, err := matcher.CompileClient(includeRe[0].Pattern()); err != nil {
				return nil, fmt.Errorf("invalid include regex for provider mode: %v", err)
			}
		}
		if len(excludeRe) > 0 {
			if _, err := matcher.CompileClient(excludeRe[0].Pattern()); err != nil {
				return nil, fmt.Errorf("invalid exclude regex for provider mode: %v", err)
			}
		}
	}

	httpSubCount := 0
	for _, entry := range subURLs {
		group, link, err := splitSourceTag(entry)
		if err != nil {
			return nil, err
		}
		if provider && group != "" {
			return nil, errors.New("provider mode does not support tag:<group>, sources")
		}
		if parser.IsShareLink(link) {
			continue
		}
		if precheckTargetSSRF {
			if err := validateHTTPTargetURL(link, s.cfg.Fetch.AllowPrivateIPs, s.cfg.Fetch.PrivateCIDRs()); err != nil {
				return nil, fmt.Errorf("invalid url parameter: %s", config.RedactString(err.Error()))
			}
		}
		if u, uerr := url.Parse(link); uerr == nil {
			scheme := strings.ToLower(u.Scheme)
			if scheme == "http" || scheme == "https" {
				httpSubCount++
			}
		}
	}
	if provider && httpSubCount == 0 {
		return nil, errors.New("provider mode needs at least one http(s) subscription url")
	}

	return &subParams{
		target:           target,
		name:             name,
		ver:              ver,
		template:         template,
		subURLs:          subURLs,
		configURL:        firstNonEmpty(cfgURL, s.cfg.DefaultConfigURL),
		resolvedUA:       resolvedUA,
		uaOverride:       uaOverride,
		userProxy:        userProxy,
		includeRe:        includeRe,
		excludeRe:        excludeRe,
		provider:         provider,
		providerInterval: providerInterval,
	}, nil
}

func splitSourceTag(raw string) (group, link string, err error) {
	trimmed := strings.TrimSpace(raw)
	rest, ok := strings.CutPrefix(trimmed, "tag:")
	if !ok {
		return "", trimmed, nil
	}
	name, tail, found := strings.Cut(rest, ",")
	if !found || strings.TrimSpace(name) == "" || strings.TrimSpace(tail) == "" {
		return "", "", errors.New("invalid url entry: tag prefix must be tag:<name>,<url>")
	}
	return strings.TrimSpace(name), strings.TrimSpace(tail), nil
}

func validateHTTPTargetURL(raw string, allowPrivate bool, allowCIDRs []netip.Prefix) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return fmt.Errorf("invalid url: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return fmt.Errorf("unsupported scheme %q (allowed: http, https)", scheme)
	}
	if u.Hostname() == "" {
		return errors.New("missing host in URL")
	}
	if allowPrivate {
		return nil
	}
	return fetch.ValidateTargetURL(raw, false, allowCIDRs)
}

func validateProxyScheme(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return fmt.Errorf("invalid url: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" && scheme != "socks5" && scheme != "socks5h" {
		return fmt.Errorf("unsupported scheme %q", scheme)
	}
	if u.Hostname() == "" {
		return errors.New("missing host in URL")
	}
	return nil
}

type shortConfigResponse struct {
	Enabled        bool   `json:"enabled"`
	AllowCustomKey bool   `json:"allow_custom_key"`
	AuthRequired   bool   `json:"auth_required"`
	CanManage      bool   `json:"can_manage"`
	BaseURL        string `json:"base_url"`
	PathPrefix     string `json:"path_prefix"`
}

func (s *Server) handleShortConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	enabled := s.shortlinkEnabled()
	hasToken := strings.TrimSpace(s.cfg.APIAccessToken) != ""
	resp := shortConfigResponse{
		Enabled:        enabled,
		AllowCustomKey: enabled && s.cfg.Shortlink.AllowCustomKey,
		AuthRequired:   enabled && hasToken,
		CanManage:      enabled && hasToken,
		BaseURL:        strings.TrimRight(strings.TrimSpace(s.cfg.Shortlink.BaseURL), "/"),
		PathPrefix:     s.shortlinkPrefix(),
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	_ = json.NewEncoder(w).Encode(resp)
}

type shortCreateRequest struct {
	URL   string `json:"url"`
	Query string `json:"query"`
	Key   string `json:"key"`
	TTL   string `json:"ttl"`
}

type shortUpdateRequest struct {
	URL   string  `json:"url"`
	Query string  `json:"query"`
	TTL   *string `json:"ttl"`
}

type shortLinkResponse struct {
	Key       string     `json:"key"`
	Path      string     `json:"path"`
	ShortURL  string     `json:"short_url"`
	Custom    bool       `json:"custom"`
	CreatedAt time.Time  `json:"created_at"`
	UpdatedAt *time.Time `json:"updated_at,omitempty"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
}

func (s *Server) handleShortCreateRoute() http.Handler {
	postHandler := s.rateLimit(s.authenticate(http.HandlerFunc(s.handleShortCreate)))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.shortlinkEnabled() {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		postHandler.ServeHTTP(w, r)
	})
}

func (s *Server) handleShortItemRoute() http.Handler {
	authedManage := s.rateLimit(s.requireShortlinkManageAuth(http.HandlerFunc(s.handleShortItem)))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.shortlinkEnabled() {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodPut && r.Method != http.MethodDelete {
			w.Header().Set("Allow", "PUT, DELETE")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		authedManage.ServeHTTP(w, r)
	})
}

func (s *Server) requireShortlinkManageAuth(next http.Handler) http.Handler {
	authed := s.authenticate(next)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.TrimSpace(s.cfg.APIAccessToken) == "" {
			http.Error(w, "forbidden: shortlink management (PUT/DELETE) requires api_access_token", http.StatusForbidden)
			return
		}
		authed.ServeHTTP(w, r)
	})
}

func (s *Server) handleShortCreate(w http.ResponseWriter, r *http.Request) {
	if !isJSONContentType(r.Header.Get("Content-Type")) {
		http.Error(w, "unsupported media type: Content-Type must be application/json", http.StatusUnsupportedMediaType)
		return
	}
	var req shortCreateRequest
	if err := decodeLimitedJSON(w, r, &req); err != nil {
		writeJSONDecodeError(w, err)
		return
	}

	rawQuery, err := shortlink.ExtractRawQuery(req.URL, req.Query)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	normQuery, vals, err := shortlink.NormalizeQuery(rawQuery)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if _, err := s.validateSubParams(vals, true); err != nil {
		http.Error(w, config.RedactString(err.Error()), http.StatusBadRequest)
		return
	}

	opts := shortlink.CreateOptions{
		Key:           strings.TrimSpace(req.Key),
		UseDefaultTTL: strings.TrimSpace(req.TTL) == "",
	}
	if !opts.UseDefaultTTL {
		d, err := config.ParseShortlinkTTL(req.TTL)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		opts.TTL = d
	}

	entry, created, err := s.shortlinks.Create(normQuery, opts)
	if err != nil {
		writeShortlinkStoreError(w, err)
		return
	}

	status := http.StatusOK
	if created {
		status = http.StatusCreated
	}
	s.writeShortlinkResponse(w, r, status, entry)
}

func (s *Server) handleShortItem(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimPrefix(r.URL.Path, "/short/")
	if id == "" || strings.Contains(id, "/") {
		http.NotFound(w, r)
		return
	}

	switch r.Method {
	case http.MethodDelete:
		if err := s.shortlinks.Delete(id); err != nil {
			writeShortlinkStoreError(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)

	case http.MethodPut:
		if !isJSONContentType(r.Header.Get("Content-Type")) {
			http.Error(w, "unsupported media type: Content-Type must be application/json", http.StatusUnsupportedMediaType)
			return
		}
		var req shortUpdateRequest
		if err := decodeLimitedJSON(w, r, &req); err != nil {
			writeJSONDecodeError(w, err)
			return
		}
		rawQuery, err := shortlink.ExtractRawQuery(req.URL, req.Query)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		normQuery, vals, err := shortlink.NormalizeQuery(rawQuery)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if _, err := s.validateSubParams(vals, true); err != nil {
			http.Error(w, config.RedactString(err.Error()), http.StatusBadRequest)
			return
		}
		opts := shortlink.UpdateOptions{}
		if req.TTL != nil && strings.TrimSpace(*req.TTL) != "" {
			d, err := config.ParseShortlinkTTL(*req.TTL)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			opts.UpdateTTL = true
			opts.TTL = d
		}
		entry, err := s.shortlinks.Update(id, normQuery, opts)
		if err != nil {
			writeShortlinkStoreError(w, err)
			return
		}
		s.writeShortlinkResponse(w, r, http.StatusOK, entry)
	}
}

func (s *Server) handleShortResolve(w http.ResponseWriter, r *http.Request) {
	if !s.shortlinkEnabled() {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	prefix := s.shortlinkPrefix()
	id := strings.TrimPrefix(r.URL.Path, prefix)
	if id == "" || strings.Contains(id, "/") {
		http.NotFound(w, r)
		return
	}

	entry, ok := s.shortlinks.Get(id)
	if !ok {
		http.NotFound(w, r)
		return
	}

	storedQuery, err := url.ParseQuery(entry.Query)
	if err != nil {
		http.NotFound(w, r)
		return
	}

	reqQuery := r.URL.Query()
	if boolParam(reqQuery.Get("check"), false) {
		storedQuery.Set("check", "true")
	}
	if boolParam(reqQuery.Get("nocache"), false) {
		storedQuery.Set("nocache", "1")
	}

	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	s.serveSub(w, r, storedQuery)
}

func (s *Server) rootOrShortResolveHandler(webHandler http.Handler) http.Handler {
	resolveHandler := s.rateLimit(http.HandlerFunc(s.handleShortResolve))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.shortlinkEnabled() && r.URL.Path != "/" && r.URL.Path != "/index.html" {
			id := strings.TrimPrefix(r.URL.Path, "/")
			if id != "" && !strings.Contains(id, "/") && shortlink.ValidateKey(id) == nil {
				resolveHandler.ServeHTTP(w, r)
				return
			}
		}
		webHandler.ServeHTTP(w, r)
	})
}

func (s *Server) writeShortlinkResponse(w http.ResponseWriter, r *http.Request, status int, entry shortlink.Entry) {
	path := s.shortlinkPrefix() + entry.Key
	resp := shortLinkResponse{
		Key:       entry.Key,
		Path:      path,
		ShortURL:  s.shortlinkOrigin(r) + path,
		Custom:    entry.Custom,
		CreatedAt: entry.CreatedAt,
	}
	if !entry.UpdatedAt.IsZero() {
		t := entry.UpdatedAt
		resp.UpdatedAt = &t
	}
	if !entry.ExpiresAt.IsZero() {
		t := entry.ExpiresAt
		resp.ExpiresAt = &t
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(resp)
}

func isValidOriginHost(host string) bool {
	if host == "" || strings.ContainsAny(host, " \t\r\n/\\@?#") {
		return false
	}
	u, err := url.Parse("http://" + host)
	if err != nil || u.Hostname() == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	return true
}

func (s *Server) shortlinkOrigin(r *http.Request) string {
	if base := strings.TrimRight(strings.TrimSpace(s.cfg.Shortlink.BaseURL), "/"); base != "" {
		return base
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	host := r.Host

	remoteHost, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		remoteHost = r.RemoteAddr
	}
	if s.isTrustedProxy(remoteHost) {
		if xfp := strings.TrimSpace(strings.SplitN(r.Header.Get("X-Forwarded-Proto"), ",", 2)[0]); xfp != "" {
			lower := strings.ToLower(xfp)
			if lower == "http" || lower == "https" {
				scheme = lower
			}
		}
		if xfh := strings.TrimSpace(strings.SplitN(r.Header.Get("X-Forwarded-Host"), ",", 2)[0]); isValidOriginHost(xfh) {
			host = xfh
		}
	}
	if !isValidOriginHost(host) {
		return ""
	}
	return scheme + "://" + host
}

func (s *Server) redactLogPath(p string) string {
	if strings.HasPrefix(p, "/short/") && len(p) > len("/short/") {
		return "/short/***"
	}
	prefix := s.shortlinkPrefix()
	if prefix != "/" {
		if strings.HasPrefix(p, prefix) && len(p) > len(prefix) {
			return prefix + "***"
		}
		return p
	}
	if p != "/" && p != "/index.html" && strings.HasPrefix(p, "/") {
		id := strings.TrimPrefix(p, "/")
		if id != "" && !strings.Contains(id, "/") && shortlink.ValidateKey(id) == nil {
			return "/***"
		}
	}
	return p
}

func isJSONContentType(ct string) bool {
	if ct == "" {
		return false
	}
	mediaType, _, err := mime.ParseMediaType(ct)
	if err != nil {
		return false
	}
	return strings.EqualFold(mediaType, "application/json")
}

func decodeLimitedJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxShortlinkBodyBytes)
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return errors.New("request body must contain a single JSON object")
	}
	return nil
}

func writeJSONDecodeError(w http.ResponseWriter, err error) {
	var maxErr *http.MaxBytesError
	if errors.As(err, &maxErr) {
		http.Error(w, "request body too large (max 16KB)", http.StatusRequestEntityTooLarge)
		return
	}
	http.Error(w, "invalid JSON body: "+err.Error(), http.StatusBadRequest)
}

func writeShortlinkStoreError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, shortlink.ErrNotFound):
		http.Error(w, "shortlink not found", http.StatusNotFound)
	case errors.Is(err, shortlink.ErrKeyExists):
		http.Error(w, err.Error(), http.StatusConflict)
	case errors.Is(err, shortlink.ErrCustomKeyDisabled):
		http.Error(w, err.Error(), http.StatusForbidden)
	case errors.Is(err, shortlink.ErrStoreFull):
		http.Error(w, err.Error(), http.StatusInsufficientStorage)
	case errors.Is(err, shortlink.ErrInvalidKey),
		errors.Is(err, shortlink.ErrReservedKey),
		errors.Is(err, shortlink.ErrInvalidQuery),
		errors.Is(err, shortlink.ErrQueryTooLarge):
		http.Error(w, err.Error(), http.StatusBadRequest)
	default:
		http.Error(w, "shortlink storage error", http.StatusInternalServerError)
	}
}
