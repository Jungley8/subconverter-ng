package generator

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/url"
	"strconv"
	"strings"

	"github.com/Jungley8/subconverter-ng/internal/extconfig"
	"github.com/Jungley8/subconverter-ng/internal/proxy"
)

// GenerateV2ray renders nodes as a base64-encoded list of share-links (ss://,
// vmess://, vless://, trojan://, hysteria2://, tuic://). This is the universal
// "v2ray"/"mixed" subscription consumed by v2rayN, NekoBox, Shadowrocket, etc.
// It carries no groups or rules — the client manages those. Protocols without a
// share-link form are skipped and reported in Result.SkippedNodes.
func GenerateV2ray(_ context.Context, nodes []*proxy.Proxy, cfg *extconfig.Config, _ Fetcher, opts Options) (*Result, error) {
	res := &Result{ContentType: ctText}
	prepared, err := prepareNodes(nodes, cfg, opts, res)
	if err != nil {
		return nil, err
	}
	nodes = prepared

	links := make([]string, 0, len(nodes))
	for _, n := range nodes {
		link, ok := nodeShareLink(n)
		if !ok {
			res.SkippedNodes = append(res.SkippedNodes, n.Name+" ("+n.Type+": no share-link form)")
			continue
		}
		links = append(links, link)
	}

	joined := strings.Join(links, "\n")
	encoded := base64.StdEncoding.EncodeToString([]byte(joined))
	res.Output = []byte(encoded)
	return res, nil
}

// nodeShareLink renders a single node to its share-link URI, reading from the
// node's Clash field bag. ok is false for protocols with no URI form.
func nodeShareLink(n *proxy.Proxy) (string, bool) {
	c := n.Clash
	host := cs(c, "server")
	port := ci(c, "port")
	hostport := net.JoinHostPort(host, strconv.Itoa(port))
	frag := "#" + encodeFragment(n.Name)

	switch n.Type {
	case "ss":
		userinfo := base64.RawURLEncoding.EncodeToString([]byte(cs(c, "cipher") + ":" + cs(c, "password")))
		link := "ss://" + userinfo + "@" + hostport
		if q := ssPluginQuery(c); q != "" {
			link += "?" + q
		}
		return link + frag, true

	case "vmess":
		j := map[string]any{
			"v":    "2",
			"ps":   n.Name,
			"add":  host,
			"port": strconv.Itoa(port),
			"id":   cs(c, "uuid"),
			"aid":  strconv.Itoa(ci(c, "alterId")),
			"scy":  firstNonEmptyStr(cs(c, "cipher"), "auto"),
			"net":  firstNonEmptyStr(cs(c, "network"), "tcp"),
			"type": "none",
			"tls":  tlsField(c),
		}
		applyVMessTransportJSON(j, c)
		if sni := cs(c, "servername"); sni != "" {
			j["sni"] = sni
		}
		b, _ := json.Marshal(j)
		return "vmess://" + base64.StdEncoding.EncodeToString(b), true

	case "vless":
		q := url.Values{}
		q.Set("encryption", firstNonEmptyStr(cs(c, "encryption"), "none"))
		ro := cmap(c, "reality-opts")
		switch {
		case len(ro) > 0:
			q.Set("security", "reality")
			if pbk := cs(ro, "public-key"); pbk != "" {
				q.Set("pbk", pbk)
			}
			if sid := cs(ro, "short-id"); sid != "" {
				q.Set("sid", sid)
			}
		case cb(c, "tls"):
			q.Set("security", "tls")
		default:
			q.Set("security", "none")
		}
		if sni := cs(c, "servername"); sni != "" {
			q.Set("sni", sni)
		}
		if fp := cs(c, "client-fingerprint"); fp != "" {
			q.Set("fp", fp)
		}
		if flow := cs(c, "flow"); flow != "" {
			q.Set("flow", flow)
		}
		if (cb(c, "tls") || len(ro) > 0) && cb(c, "skip-cert-verify") {
			q.Set("allowInsecure", "1")
		}
		applyV2RayTransportQuery(q, c)
		return "vless://" + cs(c, "uuid") + "@" + hostport + "?" + q.Encode() + frag, true

	case "trojan":
		q := url.Values{}
		if sni := cs(c, "sni"); sni != "" {
			q.Set("sni", sni)
		}
		if cb(c, "skip-cert-verify") {
			q.Set("allowInsecure", "1")
		}
		applyV2RayTransportQuery(q, c)
		return "trojan://" + cs(c, "password") + "@" + hostport + "?" + q.Encode() + frag, true

	case "snell":
		if cs(c, "psk") == "" {
			return "", false
		}
		return shareSnell(n), true

	case "ssh":
		if cs(c, "username") == "" ||
			(cs(c, "password") == "" && cs(c, "private-key") == "") {
			return "", false
		}
		return shareSSH(n), true

	case "naive":
		return shareNaive(n), true

	case "anytls":
		if cs(c, "password") == "" {
			return "", false
		}
		return shareAnyTLS(n), true

	case "sudoku":
		if cs(c, "key") == "" {
			return "", false
		}
		return shareSudoku(n), true

	case "shadowquic":
		if cs(c, "username") == "" || cs(c, "password") == "" {
			return "", false
		}
		return shareShadowQUIC(n), true

	case "hysteria2":
		q := url.Values{}
		if sni := cs(c, "sni"); sni != "" {
			q.Set("sni", sni)
		}
		if cb(c, "skip-cert-verify") {
			q.Set("insecure", "1")
		}
		if obfs := cs(c, "obfs"); obfs != "" {
			q.Set("obfs", obfs)
			q.Set("obfs-password", cs(c, "obfs-password"))
		}
		if v := ci(c, "obfs-min-packet-size"); v > 0 {
			q.Set("minPacketSize", strconv.Itoa(v))
		}
		if v := ci(c, "obfs-max-packet-size"); v > 0 {
			q.Set("maxPacketSize", strconv.Itoa(v))
		}
		if alpn := joinAny(c["alpn"]); alpn != "" {
			q.Set("alpn", alpn)
		}
		if fp := cs(c, "fingerprint"); fp != "" {
			q.Set("pinSHA256", fp)
		}
		if ports := cs(c, "ports"); ports != "" {
			q.Set("mport", ports)
		}
		if hop := cs(c, "hop-interval"); hop != "" {
			q.Set("hop-interval", hop)
		}
		if up := cs(c, "up"); up != "" {
			q.Set("up", up)
		}
		if down := cs(c, "down"); down != "" {
			q.Set("down", down)
		}
		if bbr := cs(c, "bbr-profile"); bbr != "" {
			q.Set("bbr-profile", bbr)
		}
		link := "hysteria2://" + cs(c, "password") + "@" + hostport
		if enc := q.Encode(); enc != "" {
			link += "?" + enc
		}
		return link + frag, true

	case "tuic":
		q := url.Values{}
		if cc := cs(c, "congestion-controller"); cc != "" {
			q.Set("congestion_control", cc)
		}
		if mode := cs(c, "udp-relay-mode"); mode != "" {
			q.Set("udp_relay_mode", mode)
		}
		if sni := cs(c, "sni"); sni != "" {
			q.Set("sni", sni)
		}
		if alpn := joinAny(c["alpn"]); alpn != "" {
			q.Set("alpn", alpn)
		}
		if cb(c, "skip-cert-verify") {
			q.Set("allow_insecure", "1")
		}
		// TUIC v4 is token-only; v5 carries uuid:password.
		userinfo := cs(c, "uuid") + ":" + cs(c, "password")
		if n.Version == 4 {
			userinfo = url.User(cs(c, "password")).String()
		}
		return "tuic://" + userinfo + "@" + hostport + "?" + q.Encode() + frag, true

	case "socks5", "socks":
		link := "socks5://"
		u := cs(c, "username")
		pw := cs(c, "password")
		if u != "" || pw != "" {
			link += url.UserPassword(u, pw).String() + "@"
		}
		link += hostport + frag
		return link, true

	case "http":
		link := "http://"
		if cb(c, "tls") {
			link = "https://"
		}
		u := cs(c, "username")
		pw := cs(c, "password")
		if u != "" || pw != "" {
			link += url.UserPassword(u, pw).String() + "@"
		}
		link += hostport + frag
		return link, true

	case "wireguard":
		if cs(c, "private-key") == "" || cs(c, "public-key") == "" {
			return "", false
		}
		q := url.Values{}
		if pk := cs(c, "public-key"); pk != "" {
			q.Set("publickey", pk)
		}
		var addrs []string
		if ip := cs(c, "ip"); ip != "" {
			addrs = append(addrs, ip)
		}
		if ipv6 := cs(c, "ipv6"); ipv6 != "" {
			addrs = append(addrs, ipv6)
		}
		if len(addrs) > 0 {
			q.Set("address", strings.Join(addrs, ","))
		}
		if psk := cs(c, "pre-shared-key"); psk != "" {
			q.Set("presharedkey", psk)
		}
		if mtu := ci(c, "mtu"); mtu > 0 {
			q.Set("mtu", strconv.Itoa(mtu))
		}
		if rsv := parseReserved(c["reserved"]); len(rsv) > 0 {
			var parts []string
			for _, v := range rsv {
				parts = append(parts, strconv.Itoa(v))
			}
			q.Set("reserved", strings.Join(parts, ","))
		}
		if dns := joinAny(c["dns"]); dns != "" {
			q.Set("dns", dns)
		}
		appendAmneziaWGQuery(q, c)
		link := "wireguard://" + url.User(cs(c, "private-key")).String() + "@" + hostport
		if enc := q.Encode(); enc != "" {
			link += "?" + enc
		}
		return link + frag, true

	case "hysteria":
		q := url.Values{}
		if auth := cs(c, "auth-str"); auth != "" {
			q.Set("auth", auth)
		}
		if up := cs(c, "up"); up != "" {
			q.Set("upmbps", up)
		}
		if down := cs(c, "down"); down != "" {
			q.Set("downmbps", down)
		}
		if sni := getSNI(c); sni != "" {
			q.Set("peer", sni)
		}
		if cb(c, "skip-cert-verify") {
			q.Set("insecure", "1")
		}
		if obfs := cs(c, "obfs"); obfs != "" {
			q.Set("obfs", obfs)
		}
		if alpn := joinAny(c["alpn"]); alpn != "" {
			q.Set("alpn", alpn)
		}
		if proto := cs(c, "protocol"); proto != "" {
			q.Set("protocol", proto)
		}
		link := "hysteria://" + hostport
		if enc := q.Encode(); enc != "" {
			link += "?" + enc
		}
		return link + frag, true

	case "ssr":
		protocol := cs(c, "protocol")
		method := cs(c, "cipher")
		obfs := cs(c, "obfs")
		passB64 := base64.RawURLEncoding.EncodeToString([]byte(cs(c, "password")))
		q := url.Values{}
		if op := cs(c, "obfs-param"); op != "" {
			q.Set("obfsparam", base64.RawURLEncoding.EncodeToString([]byte(op)))
		}
		if pp := cs(c, "protocol-param"); pp != "" {
			q.Set("protoparam", base64.RawURLEncoding.EncodeToString([]byte(pp)))
		}
		if n.Name != "" {
			q.Set("remarks", base64.RawURLEncoding.EncodeToString([]byte(n.Name)))
		}
		body := host + ":" + strconv.Itoa(port) + ":" + protocol + ":" + method + ":" + obfs + ":" + passB64
		if enc := q.Encode(); enc != "" {
			body += "/?" + enc
		}
		return "ssr://" + base64.RawURLEncoding.EncodeToString([]byte(body)), true
	}
	return "", false
}

// ssPluginQuery builds the SIP002 plugin query value for an SS node, or "" when
// the node has no plugin.
func ssPluginQuery(c map[string]any) string {
	spec := ssPluginSpec(c)
	if spec == "" {
		return ""
	}
	return "plugin=" + url.QueryEscape(spec)
}

// ssPluginSpec renders the SIP003 plugin spec ("obfs-local;obfs=http;obfs-host=x")
// shared by the ss:// query form and the SSD plugin/plugin_options fields.
func ssPluginSpec(c map[string]any) string {
	plugin := cs(c, "plugin")
	if plugin == "" {
		return ""
	}
	opts := cmap(c, "plugin-opts")
	var parts []string
	switch plugin {
	case "obfs":
		parts = append(parts, "obfs-local", "obfs="+cs(opts, "mode"))
		if h := cs(opts, "host"); h != "" {
			parts = append(parts, "obfs-host="+h)
		}
	case "v2ray-plugin":
		parts = append(parts, "v2ray-plugin", "mode="+firstNonEmptyStr(cs(opts, "mode"), "websocket"))
		if cb(opts, "tls") {
			parts = append(parts, "tls")
		}
		if h := cs(opts, "host"); h != "" {
			parts = append(parts, "host="+h)
		}
		if p := cs(opts, "path"); p != "" {
			parts = append(parts, "path="+p)
		}
	case "shadow-tls":
		parts = append(parts, "shadow-tls")
		if h := cs(opts, "host"); h != "" {
			parts = append(parts, "host="+h)
		}
		if pw := cs(opts, "password"); pw != "" {
			parts = append(parts, "password="+pw)
		}
		if v := ci(opts, "version"); v > 0 {
			parts = append(parts, "version="+strconv.Itoa(v))
		}
	default:
		return ""
	}
	return strings.Join(parts, ";")
}

// applyVMessTransportJSON fills net/host/path/type into a vmess share-link JSON
// from the node's Clash transport options.
func applyVMessTransportJSON(j map[string]any, c map[string]any) {
	network := firstNonEmptyStr(cs(c, "network"), "tcp")
	switch {
	case isHTTPUpgrade(c):
		ws := cmap(c, "ws-opts")
		j["net"] = "httpupgrade"
		j["path"] = cs(ws, "path")
		if hdr := cmap(ws, "headers"); hdr != nil {
			j["host"] = cs(hdr, "Host")
		}
	case isXHTTP(c) || network == "splithttp":
		xo := cmap(c, "xhttp-opts")
		j["net"] = "xhttp"
		j["path"] = cs(xo, "path")
		j["host"] = cs(xo, "host")
		if m := cs(xo, "mode"); m != "" {
			j["mode"] = m
		}
		if extra := xhttpExtraJSON(xo); extra != "" {
			j["extra"] = extra
		}
	case network == "ws":
		ws := cmap(c, "ws-opts")
		j["path"] = cs(ws, "path")
		if hdr := cmap(ws, "headers"); hdr != nil {
			j["host"] = cs(hdr, "Host")
		}
	case network == "grpc":
		j["path"] = cs(cmap(c, "grpc-opts"), "grpc-service-name")
	case network == "h2":
		h2 := cmap(c, "h2-opts")
		j["path"] = cs(h2, "path")
		j["host"] = joinAny(h2["host"])
	}
}

// applyV2RayTransportQuery fills type/host/path/serviceName query params shared
// by vless/trojan share-links.
func applyV2RayTransportQuery(q url.Values, c map[string]any) {
	network := firstNonEmptyStr(cs(c, "network"), "tcp")
	if network == "splithttp" {
		network = "xhttp"
	}
	q.Set("type", network)
	switch {
	case isHTTPUpgrade(c):
		q.Set("type", "httpupgrade")
		ws := cmap(c, "ws-opts")
		if p := cs(ws, "path"); p != "" {
			q.Set("path", p)
		}
		if hdr := cmap(ws, "headers"); hdr != nil {
			if h := cs(hdr, "Host"); h != "" {
				q.Set("host", h)
			}
		}
	case isXHTTP(c) || network == "xhttp":
		xo := cmap(c, "xhttp-opts")
		if p := cs(xo, "path"); p != "" {
			q.Set("path", p)
		}
		if h := cs(xo, "host"); h != "" {
			q.Set("host", h)
		}
		if m := cs(xo, "mode"); m != "" {
			q.Set("mode", m)
		}
		if extra := xhttpExtraJSON(xo); extra != "" {
			q.Set("extra", extra)
		}
	case network == "ws":
		ws := cmap(c, "ws-opts")
		if p := cs(ws, "path"); p != "" {
			q.Set("path", p)
		}
		if hdr := cmap(ws, "headers"); hdr != nil {
			if h := cs(hdr, "Host"); h != "" {
				q.Set("host", h)
			}
		}
	case network == "grpc":
		if sn := cs(cmap(c, "grpc-opts"), "grpc-service-name"); sn != "" {
			q.Set("serviceName", sn)
		}
	case network == "h2":
		h2 := cmap(c, "h2-opts")
		if p := cs(h2, "path"); p != "" {
			q.Set("path", p)
		}
		if h := joinAny(h2["host"]); h != "" {
			q.Set("host", h)
		}
	}
}

// tlsField returns "tls" when the node enables TLS, else "".
func tlsField(c map[string]any) string {
	if cb(c, "tls") {
		return "tls"
	}
	return ""
}

// encodeFragment percent-encodes a node name for use in a URI fragment, keeping
// spaces as %20 (url.QueryEscape would turn them into '+').
func encodeFragment(name string) string {
	return strings.ReplaceAll(url.QueryEscape(name), "+", "%20")
}

func firstNonEmptyStr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// joinAny renders a string or []string/[]any value as a comma-separated string
// (used for alpn / h2 host lists).
func joinAny(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case []string:
		return strings.Join(t, ",")
	case []any:
		var parts []string
		for _, e := range t {
			if s, ok := e.(string); ok {
				parts = append(parts, s)
			}
		}
		return strings.Join(parts, ",")
	}
	return ""
}
