package parser

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/Jungley8/subconverter-ng/internal/proxy"
)

// parseSudoku handles sudoku:// share links in two community forms:
//
//  1. URL form (Shadowrocket / panels / Sub-Store):
//     sudoku://<key>@<host>:<port>?aead-method=chacha20-poly1305&table-type=prefer_ascii
//     &padding-min=2&padding-max=7&httpmask-mode=stream&httpmask-tls=1&httpmask-host=...#name
//  2. Base64-JSON shortlink form (SUDOKU-ASCII/sudoku):
//     sudoku://<base64-json>[#name]
func parseSudoku(uri string) (*proxy.Proxy, error) {
	u, err := url.Parse(uri)
	if err != nil {
		return nil, fmt.Errorf("sudoku: %w", err)
	}
	if u.User != nil && u.Hostname() != "" && atoiPort(u.Port()) > 0 {
		return parseSudokuURL(u)
	}
	// Fall back to base64-encoded JSON body (sudoku://<b64>[#name]).
	raw := strings.TrimPrefix(uri, "sudoku://")
	if strings.HasPrefix(strings.ToLower(uri), "sudoku://") {
		raw = uri[len("sudoku://"):]
	}
	var fragName string
	if idx := strings.IndexByte(raw, '#'); idx >= 0 {
		if dec, err := url.QueryUnescape(raw[idx+1:]); err == nil {
			fragName = dec
		} else {
			fragName = raw[idx+1:]
		}
		raw = raw[:idx]
	}
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, fmt.Errorf("sudoku: empty payload")
	}
	return parseSudokuJSON(raw, fragName)
}

func parseSudokuURL(u *url.URL) (*proxy.Proxy, error) {
	key := u.User.Username()
	host := u.Hostname()
	port := atoiPort(u.Port())
	if key == "" || host == "" || port == 0 {
		return nil, fmt.Errorf("sudoku: missing key/host/port")
	}
	q := u.Query()
	name := fragmentName(u, fmt.Sprintf("%s:%d", host, port))

	p := proxy.New("sudoku", name, host, port)
	p.Set("key", key)

	if aead := firstNonEmptyStr(q.Get("aead-method"), q.Get("aead_method"), q.Get("aead")); aead != "" {
		p.Set("aead-method", aead)
	}
	if v := firstNonEmptyStr(q.Get("padding-min"), q.Get("padding_min")); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			p.SetRaw("padding-min", n)
		}
	}
	if v := firstNonEmptyStr(q.Get("padding-max"), q.Get("padding_max")); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			p.SetRaw("padding-max", n)
		}
	}
	if tt := firstNonEmptyStr(q.Get("table-type"), q.Get("table_type"), q.Get("ascii")); tt != "" {
		p.Set("table-type", tt)
	}
	if ct := firstNonEmptyStr(q.Get("custom-table"), q.Get("custom_table")); ct != "" {
		p.Set("custom-table", ct)
	}
	if cts := firstNonEmptyStr(q.Get("custom-tables"), q.Get("custom_tables")); cts != "" {
		if list := splitCSV(cts); len(list) > 0 {
			p.Set("custom-tables", list)
		}
	}
	if mux := q.Get("multiplex"); mux != "" {
		p.Set("multiplex", mux)
	}
	if q.Has("enable-pure-downlink") || q.Has("enable_pure_downlink") {
		raw := firstNonEmptyStr(q.Get("enable-pure-downlink"), q.Get("enable_pure_downlink"))
		p.SetRaw("enable-pure-downlink", boolish(raw))
	}

	hm := map[string]any{}
	if q.Has("httpmask-disable") || q.Has("disable-http-mask") || q.Has("disable_http_mask") {
		raw := firstNonEmptyStr(q.Get("httpmask-disable"), q.Get("disable-http-mask"), q.Get("disable_http_mask"))
		hm["disable"] = boolish(raw)
	}
	if mode := firstNonEmptyStr(q.Get("httpmask-mode"), q.Get("http-mask-mode"), q.Get("http_mask_mode")); mode != "" {
		hm["mode"] = mode
	}
	if q.Has("httpmask-tls") || q.Has("http-mask-tls") || q.Has("http_mask_tls") {
		raw := firstNonEmptyStr(q.Get("httpmask-tls"), q.Get("http-mask-tls"), q.Get("http_mask_tls"))
		hm["tls"] = boolish(raw)
	}
	if h := firstNonEmptyStr(q.Get("httpmask-host"), q.Get("http-mask-host"), q.Get("http_mask_host")); h != "" {
		hm["host"] = h
	}
	if pr := firstNonEmptyStr(q.Get("httpmask-path-root"), q.Get("path-root"), q.Get("path_root")); pr != "" {
		hm["path-root"] = pr
	}
	if hmux := firstNonEmptyStr(q.Get("httpmask-multiplex"), q.Get("http-mask-multiplex"), q.Get("http_mask_multiplex")); hmux != "" {
		hm["multiplex"] = hmux
	}
	if len(hm) > 0 {
		p.Set("httpmask", hm)
	}
	return p, nil
}

func parseSudokuJSON(b64, fragName string) (*proxy.Proxy, error) {
	var decoded []byte
	var err error
	for _, enc := range []*base64.Encoding{
		base64.RawURLEncoding, base64.URLEncoding,
		base64.RawStdEncoding, base64.StdEncoding,
	} {
		if decoded, err = enc.DecodeString(b64); err == nil {
			break
		}
	}
	if err != nil {
		return nil, fmt.Errorf("sudoku: invalid base64: %w", err)
	}
	var m map[string]any
	if err := json.Unmarshal(decoded, &m); err != nil {
		return nil, fmt.Errorf("sudoku: invalid json: %w", err)
	}
	host := firstNonEmptyStr(cs(m, "h"), cs(m, "host"), cs(m, "server"))
	port := ci(m, "p")
	if port == 0 {
		port = ci(m, "port")
	}
	key := firstNonEmptyStr(cs(m, "k"), cs(m, "key"))
	if host == "" || port == 0 || key == "" {
		return nil, fmt.Errorf("sudoku: json missing host/port/key")
	}
	name := firstNonEmptyStr(fragName, cs(m, "name"), cs(m, "ps"), fmt.Sprintf("%s:%d", host, port))
	p := proxy.New("sudoku", name, host, port)
	p.Set("key", key)
	if aead := firstNonEmptyStr(cs(m, "e"), cs(m, "aead"), cs(m, "aead-method"), cs(m, "aead_method")); aead != "" {
		p.Set("aead-method", aead)
	}
	if tt := firstNonEmptyStr(cs(m, "a"), cs(m, "ascii"), cs(m, "table-type"), cs(m, "table_type")); tt != "" {
		p.Set("table-type", tt)
	}
	if ct := firstNonEmptyStr(cs(m, "x"), cs(m, "custom-table"), cs(m, "custom_table")); ct != "" {
		p.Set("custom-table", ct)
	}
	if _, ok := m["padding-min"]; ok {
		p.SetRaw("padding-min", ci(m, "padding-min"))
	} else if _, ok := m["padding_min"]; ok {
		p.SetRaw("padding-min", ci(m, "padding_min"))
	}
	if _, ok := m["padding-max"]; ok {
		p.SetRaw("padding-max", ci(m, "padding-max"))
	} else if _, ok := m["padding_max"]; ok {
		p.SetRaw("padding-max", ci(m, "padding_max"))
	}
	if mux := firstNonEmptyStr(cs(m, "m"), cs(m, "multiplex")); mux != "" {
		p.Set("multiplex", mux)
	}
	if _, ok := m["enable-pure-downlink"]; ok {
		p.SetRaw("enable-pure-downlink", cb(m, "enable-pure-downlink"))
	} else if _, ok := m["enable_pure_downlink"]; ok {
		p.SetRaw("enable-pure-downlink", cb(m, "enable_pure_downlink"))
	}
	return p, nil
}

func splitCSV(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ",") {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}
