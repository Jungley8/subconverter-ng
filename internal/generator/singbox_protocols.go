package generator

import (
	"strconv"
	"strings"

	"github.com/Jungley8/subconverter-ng/internal/proxy"
)

// singboxSkipReason reports why a node cannot become a sing-box outbound at all.
// Version floors are applied before this runs; this covers protocol support and
// the wrappers sing-box cannot express. An empty result means "renderable".
func singboxSkipReason(n *proxy.Proxy, schema *singboxSchema) string {
	c := n.Clash
	switch n.Type {
	case "mieru":
		return "mieru is not supported by sing-box"
	case "sudoku":
		return "sudoku is not supported by sing-box"
	case "shadowquic":
		return "shadowquic is not supported by sing-box"
	case "masque":
		if schema == nil || !schema.masqueEndpoint {
			return "masque is an endpoint in sing-box, not an outbound"
		}
	case "trusttunnel":
		return "trusttunnel is not supported by sing-box"
	case "vless":
		if enc := cs(c, "encryption"); enc != "" && !strings.EqualFold(enc, "none") {
			return "vless encryption is not supported by sing-box"
		}
	case "tuic":
		if n.Version == 4 {
			return "TUIC v4 is not supported by sing-box"
		}
	case "wireguard":
		if hasAmneziaWG(c) {
			return "AmneziaWG is not supported by sing-box"
		}
	case "snell":
		if cs(c, "psk") == "" {
			return "snell needs a psk"
		}
		if isShadowTLS(c) {
			return "snell shadow-tls: unsupported by sing-box"
		}
		v := snellVersion(c)
		if v != 4 && v != 6 {
			return "requires snell version 4 or 6"
		}
		if v == 4 {
			if mode := cs(cmap(c, "obfs-opts"), "mode"); mode != "" && mode != "http" && mode != "none" {
				return "snell obfs " + mode + " is not supported by sing-box"
			}
		}
	case "ssh":
		if cs(c, "username") == "" {
			return "ssh needs a username"
		}
		if cs(c, "password") == "" && cs(c, "private-key") == "" {
			return "ssh needs a password or private key"
		}
	}
	if isXHTTP(c) {
		return "xhttp transport is not supported by sing-box"
	}
	return ""
}

// singboxOutboundsForNode renders the outbound(s) for one node. A ShadowTLS-
// wrapped ss node is the only case with more than one.
func singboxOutboundsForNode(n *proxy.Proxy, usedTags map[string]bool, schema *singboxSchema) ([]map[string]any, bool) {
	if n.Type == "ss" && isShadowTLS(n.Clash) {
		return singboxShadowTLSChain(n, usedTags, schema)
	}
	ob, ok := nodeSingboxOutbound(n, schema)
	if !ok {
		return nil, false
	}
	return []map[string]any{ob}, true
}

// singboxNodeBase seeds the fields every outbound shares.
func singboxNodeBase(n *proxy.Proxy) map[string]any {
	return map[string]any{
		"tag":         n.Name,
		"server":      cs(n.Clash, "server"),
		"server_port": ci(n.Clash, "port"),
	}
}

// snellVersion reads the protocol version; the canonical model treats an absent
// version as 1.
func snellVersion(c map[string]any) int {
	if v := ci(c, "version"); v > 0 {
		return v
	}
	return 1
}

// singboxSnellOutbound renders a Snell outbound. snellVersion and the obfs mode
// were validated by singboxSkipReason: sing-box accepts only versions 4 and 6,
// and only the http obfs.
func singboxSnellOutbound(n *proxy.Proxy) (map[string]any, bool) {
	c := n.Clash
	v := snellVersion(c)
	if v != 4 && v != 6 {
		return nil, false
	}
	base := singboxNodeBase(n)
	base["type"] = "snell"
	base["psk"] = cs(c, "psk")
	base["version"] = v
	if uk := cs(c, "userkey"); uk != "" {
		base["userkey"] = uk
	}
	if cb(c, "reuse") {
		base["reuse"] = true
	}
	if v == 4 {
		opts := cmap(c, "obfs-opts")
		if cs(opts, "mode") == "http" {
			base["obfs_mode"] = "http"
			if h := cs(opts, "host"); h != "" {
				base["obfs_host"] = h
			}
		}
	} else if mode := cs(c, "mode"); mode != "" {
		base["mode"] = mode
	}
	if cb(c, "tfo") {
		base["tcp_fast_open"] = true
	}
	return base, true
}

// singboxSSHOutbound renders an SSH outbound.
func singboxSSHOutbound(n *proxy.Proxy) map[string]any {
	c := n.Clash
	base := singboxNodeBase(n)
	base["type"] = "ssh"
	if user := cs(c, "username"); user != "" {
		base["user"] = user
	}
	if pw := cs(c, "password"); pw != "" {
		base["password"] = pw
	}
	if pk := cs(c, "private-key"); pk != "" {
		base["private_key"] = pk
	}
	if pp := cs(c, "private-key-passphrase"); pp != "" {
		base["private_key_passphrase"] = pp
	}
	if hk := splitAny(c["host-key"]); len(hk) > 0 {
		base["host_key"] = hk
	}
	if hka := splitAny(c["host-key-algorithms"]); len(hka) > 0 {
		base["host_key_algorithms"] = hka
	}
	if cb(c, "tfo") {
		base["tcp_fast_open"] = true
	}
	return base
}

// singboxNaiveOutbound renders a naive outbound. naive is always TLS; sing-box
// exposes no insecure switch for it, so skip-cert-verify is dropped rather than
// emitted as a field the client would reject.
func singboxNaiveOutbound(n *proxy.Proxy) map[string]any {
	c := n.Clash
	base := singboxNodeBase(n)
	base["type"] = "naive"
	base["username"] = cs(c, "username")
	base["password"] = cs(c, "password")
	if cb(c, "quic") {
		base["quic"] = true
	}
	tls := map[string]any{"enabled": true}
	if sni := cs(c, "sni"); sni != "" {
		tls["server_name"] = sni
	}
	// sing-box naive rejects tls.alpn ("alpn is not supported on naive
	// outbound"); the naive stack selects its own protocol.
	base["tls"] = tls
	return base
}

// singboxShadowTLSChain renders a ShadowTLS-wrapped ss node as two outbounds:
// sing-box has no ShadowTLS plugin, so the wrapper is its own outbound and the
// shadowsocks outbound detours through it. usedTags keeps the derived tag
// unique against node names and other chains.
func singboxShadowTLSChain(n *proxy.Proxy, usedTags map[string]bool, schema *singboxSchema) ([]map[string]any, bool) {
	inner, ok := nodeSingboxOutbound(n, schema)
	if !ok {
		return nil, false
	}
	host, pass, version := shadowTLSOpts(n.Clash)
	tag := uniqueTag(n.Name+"-shadowtls", usedTags)
	usedTags[tag] = true
	inner["detour"] = tag

	wrapper := singboxNodeBase(n)
	wrapper["tag"] = tag
	wrapper["type"] = "shadowtls"
	wrapper["password"] = pass
	if version > 0 {
		wrapper["version"] = version
	}
	// Only the camouflage SNI and the uTLS fingerprint apply to the wrapper; the
	// inner node's TLS fields describe a different handshake.
	wrapper["tls"] = singboxTLS(
		map[string]any{"client-fingerprint": cs(n.Clash, "client-fingerprint")}, host, true)
	return []map[string]any{inner, wrapper}, true
}

// uniqueTag returns base, or base-2/base-3/... when the tag is already taken.
func uniqueTag(base string, used map[string]bool) string {
	if !used[base] {
		return base
	}
	for i := 2; ; i++ {
		candidate := base + "-" + strconv.Itoa(i)
		if !used[candidate] {
			return candidate
		}
	}
}

// nodeSingboxWireGuardEndpoint renders a WireGuard node in the endpoint form
// sing-box 1.13+ requires. The legacy outbound fields (local_address,
// peer_public_key) no longer decode there.
func nodeSingboxWireGuardEndpoint(n *proxy.Proxy) map[string]any {
	c := n.Clash
	ep := map[string]any{
		"type": "wireguard",
		"tag":  n.Name,
	}
	if priv := cs(c, "private-key"); priv != "" {
		ep["private_key"] = priv
	}
	if mtu := ci(c, "mtu"); mtu > 0 {
		ep["mtu"] = mtu
	}
	var addr []string
	if ip := cs(c, "ip"); ip != "" {
		if !strings.Contains(ip, "/") {
			ip += "/32"
		}
		addr = append(addr, ip)
	}
	if ipv6 := cs(c, "ipv6"); ipv6 != "" {
		if !strings.Contains(ipv6, "/") {
			ipv6 += "/128"
		}
		addr = append(addr, ipv6)
	}
	if len(addr) > 0 {
		ep["address"] = addr
	}

	peer := map[string]any{
		"address":    cs(c, "server"),
		"port":       ci(c, "port"),
		"public_key": cs(c, "public-key"),
	}
	if psk := cs(c, "pre-shared-key"); psk != "" {
		peer["pre_shared_key"] = psk
	}
	var allowed []string
	for _, a := range strings.Split(firstNonEmptyStr(cs(c, "allowed-ips"), "0.0.0.0/0,::/0"), ",") {
		if a = strings.TrimSpace(a); a != "" {
			allowed = append(allowed, a)
		}
	}
	if len(allowed) > 0 {
		peer["allowed_ips"] = allowed
	}
	if rsv := parseReserved(c["reserved"]); len(rsv) > 0 {
		peer["reserved"] = rsv
	}
	if ka := ci(c, "persistent-keepalive"); ka > 0 {
		peer["persistent_keepalive_interval"] = ka
	}
	ep["peers"] = []map[string]any{peer}
	return ep
}

// nodeSingboxMasqueEndpoint renders a MASQUE node in the masque-client endpoint
// form introduced in sing-box 1.15.
func nodeSingboxMasqueEndpoint(n *proxy.Proxy) map[string]any {
	c := n.Clash
	ep := map[string]any{
		"type":        "masque-client",
		"tag":         n.Name,
		"server":      cs(c, "server"),
		"server_port": ci(c, "port"),
	}
	if u := cs(c, "username"); u != "" {
		ep["username"] = u
	}
	if pw := cs(c, "password"); pw != "" {
		ep["password"] = pw
	}
	if proto := cs(c, "protocol"); proto != "" {
		ep["protocol"] = proto
	}
	if path := cs(c, "path"); path != "" {
		ep["path"] = path
	}
	if hdrs := cmap(c, "headers"); len(hdrs) > 0 {
		ep["headers"] = hdrs
	}
	if v := ci(c, "version"); v > 0 {
		ep["version"] = v
	}
	if cb(c, "disable-version-fallback") {
		ep["disable_version_fallback"] = true
	}
	if mode := cs(c, "http2-connect-mode"); mode != "" {
		ep["http2_connect_mode"] = mode
	}
	if cb(c, "capsule-include-context-id") {
		ep["capsule_include_context_id"] = true
	}
	var addr []string
	if ip := cs(c, "ip"); ip != "" {
		if !strings.Contains(ip, "/") {
			ip += "/32"
		}
		addr = append(addr, ip)
	}
	if ipv6 := cs(c, "ipv6"); ipv6 != "" {
		if !strings.Contains(ipv6, "/") {
			ipv6 += "/128"
		}
		addr = append(addr, ipv6)
	}
	if len(addr) > 0 {
		ep["address"] = addr
	}
	if mtu := ci(c, "mtu"); mtu > 0 {
		ep["mtu"] = mtu
	}
	ep["tls"] = singboxTLS(c, getSNI(c), true)
	return ep
}

// parseMbps extracts a leading integer Mbps value from strings like "100", "100 Mbps", or "100mbps".
func parseMbps(s string) int {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0
	}
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	if i == 0 {
		return 0
	}
	v, err := strconv.Atoi(s[:i])
	if err != nil || v <= 0 {
		return 0
	}
	return v
}

// ensureDurationSeconds turns a bare integer string like "30" into "30s",
// leaving values that already carry a unit suffix untouched.
func ensureDurationSeconds(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	last := s[len(s)-1]
	if last >= '0' && last <= '9' {
		return s + "s"
	}
	return s
}
