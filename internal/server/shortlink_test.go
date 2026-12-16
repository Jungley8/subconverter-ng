package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Jungley8/subconverter-ng/internal/config"
	"github.com/Jungley8/subconverter-ng/internal/shortlink"
)

func newShortlinkTestServer(t *testing.T, mutate func(*config.Config)) (*Server, http.Handler, *shortlink.FileStore) {
	t.Helper()
	cfg := testConfig()
	cfg.APIAccessToken = "test-secret-token"
	cfg.Shortlink.Enabled = true
	cfg.Shortlink.StorePath = filepath.Join(t.TempDir(), "shortlinks.json")
	cfg.Shortlink.AllowCustomKey = true
	cfg.Shortlink.PathPrefix = "/s/"
	cfg.Shortlink.MaxEntries = 100
	cfg.RateLimit.Burst = 100
	if mutate != nil {
		mutate(cfg)
	}
	store, err := shortlink.OpenFileStore(cfg.Shortlink.StorePath, shortlink.FileStoreOptions{
		MaxEntries:     cfg.Shortlink.MaxEntries,
		DefaultTTL:     cfg.Shortlink.DefaultTTL,
		AllowCustomKey: cfg.Shortlink.AllowCustomKey,
	})
	if err != nil {
		t.Fatalf("OpenFileStore: %v", err)
	}
	s := New(cfg).WithShortlink(store)
	return s, s.Handler(), store
}

func TestShortlink_DisabledBehavior(t *testing.T) {
	h := New(config.Default()).Handler()

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/short-config", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /short-config status = %d, want 200", rec.Code)
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", cc)
	}
	var cfgResp shortConfigResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &cfgResp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if cfgResp.Enabled || cfgResp.AllowCustomKey || cfgResp.AuthRequired || cfgResp.CanManage {
		t.Errorf("unexpected disabled short-config: %+v", cfgResp)
	}

	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodPost, "/short"},
		{http.MethodGet, "/s"},
		{http.MethodGet, "/s/abc1234567"},
		{http.MethodPut, "/short/abc1234567"},
		{http.MethodDelete, "/short/abc1234567"},
	} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(tc.method, tc.path, nil))
		if rec.Code != http.StatusNotFound {
			t.Errorf("%s %s status = %d, want 404 when disabled", tc.method, tc.path, rec.Code)
		}
	}
}

func TestShortlink_EndToEndCreateResolveUpdateDelete(t *testing.T) {
	air := fakeAirport()
	defer air.Close()

	_, h, _ := newShortlinkTestServer(t, nil)

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/short-config", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /short-config status = %d", rec.Code)
	}
	var cfgResp shortConfigResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &cfgResp); err != nil {
		t.Fatal(err)
	}
	if !cfgResp.Enabled || !cfgResp.AllowCustomKey || !cfgResp.AuthRequired || !cfgResp.CanManage || cfgResp.PathPrefix != "/s/" {
		t.Fatalf("unexpected short-config: %+v", cfgResp)
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/short", nil))
	if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != "POST" {
		t.Fatalf("GET /short = %d Allow=%q, want 405 POST", rec.Code, rec.Header().Get("Allow"))
	}

	subQuery := "target=clash&url=" + url.QueryEscape(air.URL+"/sub.txt") + "&config=" + url.QueryEscape(air.URL+"/config.init") + "&token=test-secret-token&flushcache=1"
	body, _ := json.Marshal(map[string]string{"url": air.URL + "/sub?" + subQuery})
	req := httptest.NewRequest(http.MethodPost, "/short", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated POST /short = %d, want 401", rec.Code)
	}

	req = httptest.NewRequest(http.MethodPost, "/short", bytes.NewReader(body))
	req.Header.Set("Content-Type", "text/plain")
	req.Header.Set("Authorization", "Bearer test-secret-token")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("text/plain POST /short = %d, want 415", rec.Code)
	}

	req = httptest.NewRequest(http.MethodPost, "/short", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer test-secret-token")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /short = %d body=%s, want 201", rec.Code, rec.Body.String())
	}
	var created shortLinkResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if len(created.Key) != shortlink.RandomKeyLength || created.Path != "/s/"+created.Key {
		t.Fatalf("unexpected create response: %+v", created)
	}

	req = httptest.NewRequest(http.MethodPost, "/short", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer test-secret-token")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("dedup POST /short = %d, want 200", rec.Code)
	}
	var dedup shortLinkResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &dedup); err != nil {
		t.Fatal(err)
	}
	if dedup.Key != created.Key {
		t.Fatalf("dedup key = %q, want %q", dedup.Key, created.Key)
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, created.Path, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s = %d body=%s, want 200", created.Path, rec.Code, rec.Body.String())
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "private, no-store" {
		t.Errorf("resolve Cache-Control = %q, want private, no-store", cc)
	}
	if !strings.Contains(rec.Body.String(), "proxies:") {
		t.Errorf("expected Clash YAML, got: %s", rec.Body.String())
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, created.Path+"?check=true&target=v2ray", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s?check=true = %d", created.Path, rec.Code)
	}
	var chk checkReport
	if err := json.Unmarshal(rec.Body.Bytes(), &chk); err != nil {
		t.Fatalf("unmarshal check report: %v", err)
	}
	if chk.Target != "clash" {
		t.Errorf("override target leaked: got %q, want clash", chk.Target)
	}

	customBody, _ := json.Marshal(map[string]string{"query": subQuery, "key": "my-phone"})
	req = httptest.NewRequest(http.MethodPost, "/short", bytes.NewReader(customBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer test-secret-token")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST custom /short = %d body=%s, want 201", rec.Code, rec.Body.String())
	}
	req = httptest.NewRequest(http.MethodPost, "/short", bytes.NewReader(customBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer test-secret-token")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("duplicate custom key = %d, want 409", rec.Code)
	}

	putQuery := "target=v2ray&url=" + url.QueryEscape(air.URL+"/sub.txt")
	putBody, _ := json.Marshal(map[string]string{"query": putQuery, "ttl": "24h"})
	req = httptest.NewRequest(http.MethodPut, "/short/my-phone", bytes.NewReader(putBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer test-secret-token")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT /short/my-phone = %d body=%s, want 200", rec.Code, rec.Body.String())
	}
	var updated shortLinkResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &updated); err != nil {
		t.Fatal(err)
	}
	if updated.UpdatedAt == nil || updated.ExpiresAt == nil {
		t.Errorf("PUT response missing updated_at/expires_at: %+v", updated)
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/s/my-phone?check=true", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /s/my-phone?check=true = %d", rec.Code)
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &chk); err != nil {
		t.Fatal(err)
	}
	if chk.Target != "v2ray" {
		t.Errorf("updated target = %q, want v2ray", chk.Target)
	}

	req = httptest.NewRequest(http.MethodDelete, "/short/my-phone", nil)
	req.Header.Set("Authorization", "Bearer test-secret-token")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("DELETE /short/my-phone = %d, want 204", rec.Code)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/s/my-phone", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("GET deleted /s/my-phone = %d, want 404", rec.Code)
	}
	req = httptest.NewRequest(http.MethodDelete, "/short/my-phone", nil)
	req.Header.Set("Authorization", "Bearer test-secret-token")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("second DELETE /short/my-phone = %d, want 404", rec.Code)
	}
}

func TestShortlink_AnonymousModeFailClosedManagement(t *testing.T) {
	air := fakeAirport()
	defer air.Close()

	_, h, _ := newShortlinkTestServer(t, func(cfg *config.Config) {
		cfg.APIAccessToken = ""
		cfg.Shortlink.AllowAnonymous = true
	})

	body, _ := json.Marshal(map[string]string{
		"query": "target=clash&url=" + url.QueryEscape(air.URL+"/sub.txt"),
		"key":   "anon-key",
	})
	req := httptest.NewRequest(http.MethodPost, "/short", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("anonymous POST /short = %d body=%s, want 201", rec.Code, rec.Body.String())
	}

	putReq := httptest.NewRequest(http.MethodPut, "/short/anon-key", bytes.NewReader(body))
	putReq.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, putReq)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("anonymous PUT /short/anon-key = %d, want 403", rec.Code)
	}

	delReq := httptest.NewRequest(http.MethodDelete, "/short/anon-key", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, delReq)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("anonymous DELETE /short/anon-key = %d, want 403", rec.Code)
	}
}

func TestShortlink_RootPathPrefix(t *testing.T) {
	air := fakeAirport()
	defer air.Close()

	baseOrigin := "https://" + "s.example.com"
	s, h, _ := newShortlinkTestServer(t, func(cfg *config.Config) {
		cfg.Shortlink.PathPrefix = "/"
		cfg.Shortlink.BaseURL = baseOrigin
	})

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "subconverter-ng") {
		t.Fatalf("GET / = %d, expected Web UI", rec.Code)
	}

	body, _ := json.Marshal(map[string]string{
		"query": "target=clash&url=" + url.QueryEscape(air.URL+"/sub.txt"),
		"key":   "home-net",
	})
	req := httptest.NewRequest(http.MethodPost, "/short", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer test-secret-token")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /short = %d body=%s", rec.Code, rec.Body.String())
	}
	var resp shortLinkResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Path != "/home-net" || resp.ShortURL != baseOrigin+"/home-net" {
		t.Fatalf("unexpected root-prefix response: %+v", resp)
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/home-net", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "proxies:") {
		t.Fatalf("GET /home-net = %d body=%s", rec.Code, rec.Body.String())
	}

	if got := s.redactLogPath("/home-net"); got != "/***" {
		t.Errorf("redactLogPath(/home-net) = %q, want /***", got)
	}
	if got := s.redactLogPath("/version"); got != "/version" {
		t.Errorf("redactLogPath(/version) = %q, want /version", got)
	}
	if got := s.redactLogPath("/short/home-net"); got != "/short/***" {
		t.Errorf("redactLogPath(/short/home-net) = %q, want /short/***", got)
	}
}

func TestShortlink_ValidationAndSSRFPrecheck(t *testing.T) {
	_, h, _ := newShortlinkTestServer(t, func(cfg *config.Config) {
		cfg.Fetch.AllowPrivateIPs = false
	})

	pubBase := "https://" + "s.example.com"
	loopbackSub := "http://" + "127.0.0.1:9999/sub"
	metadataCfg := "http://" + "169.254.169.254/latest"
	vlessNode := "vless://" + "uuid@1.1.1.1:443#n"

	cases := []struct {
		name  string
		query string
	}{
		{"unsupported target", "target=nonexistent&url=" + url.QueryEscape(vlessNode)},
		{"empty pipe url", "target=clash&url=|||"},
		{"oversized ua", "target=clash&url=" + url.QueryEscape(vlessNode) + "&ua=" + strings.Repeat("a", 257)},
		{"ssrf url blocked", "target=clash&url=" + url.QueryEscape(loopbackSub)},
		{"ssrf config blocked", "target=clash&url=" + url.QueryEscape(vlessNode) + "&config=" + url.QueryEscape(metadataCfg)},
		{"provider without http sub", "target=clash&provider=true&url=" + url.QueryEscape(vlessNode)},
		{"provider with template", "target=clash&provider=true&template=" + url.QueryEscape(pubBase+"/t.json") + "&url=" + url.QueryEscape(pubBase+"/sub")},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body, _ := json.Marshal(map[string]string{"query": tc.query})
			req := httptest.NewRequest(http.MethodPost, "/short", bytes.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Authorization", "Bearer test-secret-token")
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusBadRequest {
				t.Errorf("%s: status = %d body=%s, want 400", tc.name, rec.Code, rec.Body.String())
			}
		})
	}
}

func TestShortlink_OriginPrecedence(t *testing.T) {
	s, _, _ := newShortlinkTestServer(t, func(cfg *config.Config) {
		cfg.RateLimit.TrustedProxies = []string{"10.0.0.1"}
	})

	req := httptest.NewRequest(http.MethodPost, "/short", nil)
	req.Host = "internal:25500"
	req.RemoteAddr = "10.0.0.1:4444"
	req.Header.Set("X-Forwarded-Proto", "https")
	req.Header.Set("X-Forwarded-Host", "pub.example.com")
	if got := s.shortlinkOrigin(req); got != "https://"+"pub.example.com" {
		t.Errorf("trusted proxy origin = %q", got)
	}

	req.RemoteAddr = "203.0.113.5:4444"
	if got := s.shortlinkOrigin(req); got != "http://"+"internal:25500" {
		t.Errorf("untrusted proxy origin = %q", got)
	}

	req.RemoteAddr = "10.0.0.1:4444"
	for _, badHost := range []string{"evil.com/phish", "user@evil.com", "evil.com?x=1", "evil.com#frag", "evil.com evil"} {
		req.Header.Set("X-Forwarded-Host", badHost)
		if got := s.shortlinkOrigin(req); got != "https://"+"internal:25500" {
			t.Errorf("hostile X-Forwarded-Host %q leaked into origin %q", badHost, got)
		}
	}

	s.cfg.Shortlink.BaseURL = "https://" + "s.example.com/"
	if got := s.shortlinkOrigin(req); got != "https://"+"s.example.com" {
		t.Errorf("base_url origin = %q", got)
	}
}

func TestShortlink_OverflowTTLRejected(t *testing.T) {
	air := fakeAirport()
	defer air.Close()

	_, h, _ := newShortlinkTestServer(t, nil)
	for _, badTTL := range []string{"106752d", "36501d", "-1h"} {
		body, _ := json.Marshal(map[string]string{
			"query": "target=clash&url=" + url.QueryEscape(air.URL+"/sub.txt"),
			"ttl":   badTTL,
		})
		req := httptest.NewRequest(http.MethodPost, "/short", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer test-secret-token")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("POST /short ttl=%q status = %d, want 400", badTTL, rec.Code)
		}
	}
}

func TestShortlink_WhitespaceTokenConsistentAnonymous(t *testing.T) {
	air := fakeAirport()
	defer air.Close()

	_, h, _ := newShortlinkTestServer(t, func(cfg *config.Config) {
		cfg.APIAccessToken = "   "
		cfg.Shortlink.AllowAnonymous = true
	})

	body, _ := json.Marshal(map[string]string{
		"query": "target=clash&url=" + url.QueryEscape(air.URL+"/sub.txt"),
		"key":   "ws-anon",
	})
	req := httptest.NewRequest(http.MethodPost, "/short", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /short with whitespace token = %d body=%s, want 201", rec.Code, rec.Body.String())
	}

	delReq := httptest.NewRequest(http.MethodDelete, "/short/ws-anon", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, delReq)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("DELETE /short/ws-anon with whitespace token = %d, want 403", rec.Code)
	}
}
