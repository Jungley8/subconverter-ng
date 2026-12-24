package generator

import (
	"context"
	"strconv"
	"strings"

	"github.com/Jungley8/subconverter-ng/internal/extconfig"
	"github.com/Jungley8/subconverter-ng/internal/proxy"
)

// surgeFlavor selects the dialect of the INI "surge family" output. The section
// skeleton, proxy groups and rules are shared; only the per-node proxy line
// syntax differs (Surge/Shadowrocket share one form, Loon has its own).
type surgeFlavor int

const (
	flavorSurge surgeFlavor = iota
	flavorShadowrocket
	flavorLoon
)

// GenerateSurge renders a Surge .conf.
func GenerateSurge(ctx context.Context, nodes []*proxy.Proxy, cfg *extconfig.Config, f Fetcher, opts Options) (*Result, error) {
	return generateSurgeFamily(ctx, flavorSurge, nodes, cfg, f, opts)
}

// GenerateShadowrocket renders a Shadowrocket-flavoured Surge .conf (the managed
// config form Shadowrocket imports).
func GenerateShadowrocket(ctx context.Context, nodes []*proxy.Proxy, cfg *extconfig.Config, f Fetcher, opts Options) (*Result, error) {
	return generateSurgeFamily(ctx, flavorShadowrocket, nodes, cfg, f, opts)
}

// GenerateLoon renders a Loon .conf.
func GenerateLoon(ctx context.Context, nodes []*proxy.Proxy, cfg *extconfig.Config, f Fetcher, opts Options) (*Result, error) {
	return generateSurgeFamily(ctx, flavorLoon, nodes, cfg, f, opts)
}

func generateSurgeFamily(ctx context.Context, flavor surgeFlavor, nodes []*proxy.Proxy, cfg *extconfig.Config, f Fetcher, opts Options) (*Result, error) {
	res := &Result{ContentType: ctText}
	prepared, err := prepareNodes(nodes, cfg, opts, res)
	if err != nil {
		return nil, err
	}
	nodes = prepared

	var b strings.Builder
	b.WriteString("[General]\n")
	b.WriteString("loglevel = notify\n")
	b.WriteString("dns-server = 223.5.5.5, 119.29.29.29, system\n")
	b.WriteString("skip-proxy = 127.0.0.1, 192.168.0.0/16, 10.0.0.0/8, 172.16.0.0/12, localhost, *.local\n")
	b.WriteString("\n[Proxy]\n")

	// Render proxy lines, tracking which node names actually made it in so empty
	// groups (and groups referencing skipped nodes) stay loadable.
	renderer := newSurgeRenderer(flavor)
	emitted := map[string]bool{}
	allNames := make([]string, 0, len(nodes))
	for _, n := range nodes {
		line, reason := renderer.nodeLine(n)
		if reason != "" {
			res.SkippedNodes = append(res.SkippedNodes, n.Name+" ("+n.Type+": "+reason+")")
			continue
		}
		b.WriteString(line)
		b.WriteByte('\n')
		emitted[n.Name] = true
		allNames = append(allNames, n.Name)
	}
	b.WriteString(renderer.sectionsBlock())

	// list=true: emit only the [Proxy] section (plus any sections it references)
	if opts.ListOnly {
		var listB strings.Builder
		listB.WriteString("[Proxy]\n")
		listRenderer := newSurgeRenderer(flavor)
		for _, n := range nodes {
			if line, reason := listRenderer.nodeLine(n); reason == "" {
				listB.WriteString(line)
				listB.WriteByte('\n')
			}
		}
		listB.WriteString(listRenderer.sectionsBlock())
		res.Output = []byte(listB.String())
		return res, nil
	}

	// Proxy groups: reuse the shared resolver, then drop members that were not
	// emitted as proxies (so a group never points at a missing node line).
	groups, err := buildGroups(cfg.ProxyGroups, nodes, allNames, res)
	if err != nil {
		return nil, err
	}
	b.WriteString("\n[Proxy Group]\n")
	for _, g := range groups {
		b.WriteString(formatSurgeGroup(g, emitted))
		b.WriteByte('\n')
	}

	// Rules: expand to neutral rules then format in Surge syntax, dropping types
	// the family does not support.
	neutral, skippedRules := collectRules(ctx, cfg, f)
	b.WriteString("\n[Rule]\n")
	for _, r := range neutral {
		if line, ok := formatSurgeRule(r); ok {
			b.WriteString(line)
			b.WriteByte('\n')
		} else {
			skippedRules = append(skippedRules, r.Type+","+r.Value)
		}
	}
	res.SkippedRules = skippedRules

	res.Output = []byte(b.String())
	return res, nil
}

// formatSurgeGroup renders one proxy group line. Members not present in emitted
// (skipped nodes) are filtered out; if that empties the group it falls back to
// DIRECT so the config still loads.
func formatSurgeGroup(g groupOut, emitted map[string]bool) string {
	typ := g.Type
	switch typ {
	case "select", "url-test", "fallback", "load-balance":
		// supported as-is
	default:
		typ = "select" // relay and unknowns degrade to a manual selector
	}
	members := make([]string, 0, len(g.Proxies))
	for _, m := range g.Proxies {
		// Keep builtins/group refs; drop references to nodes we didn't emit.
		if m == "DIRECT" || m == "REJECT" || !isNodeName(m) || emitted[m] {
			members = append(members, m)
		}
	}
	if len(members) == 0 {
		members = []string{"DIRECT"}
	}
	parts := append([]string{typ}, members...)
	if typ != "select" {
		if g.URL != "" {
			parts = append(parts, "url="+g.URL)
		}
		if g.Interval > 0 {
			parts = append(parts, "interval="+strconv.Itoa(g.Interval))
		}
		if g.Tolerance > 0 {
			parts = append(parts, "tolerance="+strconv.Itoa(g.Tolerance))
		}
	}
	return g.Name + " = " + strings.Join(parts, ", ")
}

// isNodeName reports whether m looks like a node/group name rather than a Surge
// builtin policy. Used only to decide whether the emitted-filter applies.
func isNodeName(m string) bool { return m != "DIRECT" && m != "REJECT" && m != "REJECT-DROP" }

// surgeSupportedRuleTypes is the set of rule matchers the surge family accepts.
var surgeSupportedRuleTypes = map[string]string{
	"DOMAIN": "DOMAIN", "DOMAIN-SUFFIX": "DOMAIN-SUFFIX", "DOMAIN-KEYWORD": "DOMAIN-KEYWORD",
	"IP-CIDR": "IP-CIDR", "IP-CIDR6": "IP-CIDR6", "IP-ASN": "IP-ASN", "GEOIP": "GEOIP",
	"DST-PORT": "DEST-PORT", "SRC-PORT": "SRC-PORT", "IN-PORT": "IN-PORT",
	"SRC-IP-CIDR":  "SRC-IP-CIDR",
	"PROCESS-NAME": "PROCESS-NAME", "USER-AGENT": "USER-AGENT", "URL-REGEX": "URL-REGEX",
	"RULE-SET": "RULE-SET", "AND": "AND", "OR": "OR", "NOT": "NOT",
}

// formatSurgeRule renders a neutral rule as a Surge rule line. ok is false for
// rule types the surge family cannot express (e.g. GEOSITE/IP-SUFFIX).
func formatSurgeRule(r Rule) (string, bool) {
	if r.IsMatch() {
		return "FINAL," + r.Group, true
	}
	canon := normalizeRuleType(r.Type)
	typ, ok := surgeSupportedRuleTypes[canon]
	if !ok {
		return "", false
	}
	s := typ + "," + r.Value + "," + r.Group
	if r.Flag != "" {
		s += "," + r.Flag
	}
	return s, true
}

// nodeLine renders one node's proxy line for the renderer's flavor. A non-empty
// reason means the flavor cannot represent the node; the caller records it in
// SkippedNodes. Surge WireGuard sections are collected as a side effect.
func (r *surgeRenderer) nodeLine(n *proxy.Proxy) (string, string) {
	flavor := r.flavor
	if flavor == flavorLoon {
		if n.Type == "tuic" && n.Version == 4 {
			return "", "TUIC v4 is not supported"
		}
		if isShadowTLS(n.Clash) {
			return "", "shadow-tls is not supported"
		}
		if isXHTTP(n.Clash) {
			return "", "xhttp transport is not supported"
		}
		if n.Type == "vless" && hasVlessEncryption(n.Clash) {
			return "", "vless encryption is not supported"
		}
		switch n.Type {
		case "vmess", "vless", "trojan":
			if isHTTPUpgrade(n.Clash) {
				return "", "httpupgrade is not supported"
			}
		}
		if line, ok := loonNodeLine(n); ok {
			return line, ""
		}
		return "", "unsupported by target"
	}
	c := n.Clash
	if n.Type == "vless" && hasVlessEncryption(c) {
		return "", "vless encryption is not supported by the surge family"
	}
	server := cs(c, "server")
	port := strconv.Itoa(ci(c, "port"))
	head := n.Name + " = "

	// Only the VMess/VLESS/Trojan families carry a share-link transport here;
	// masque's "network" is its own QUIC/H2 knob and must not be gated.
	switch n.Type {
	case "vmess", "vless", "trojan":
		if reason := surgeTransportSkip(flavor, n.Type, cs(c, "network")); reason != "" {
			return "", reason
		}
	}

	switch n.Type {
	case "ss":
		if isShadowTLS(c) && flavor != flavorSurge {
			return "", "shadow-tls is not supported"
		}
		parts := []string{"ss", server, port, "encrypt-method=" + cs(c, "cipher"), "password=" + cs(c, "password")}
		if cb(c, "udp") {
			parts = append(parts, "udp-relay=true")
		}
		if cs(c, "plugin") == "obfs" {
			o := cmap(c, "plugin-opts")
			parts = append(parts, "obfs="+cs(o, "mode"))
			if h := cs(o, "host"); h != "" {
				parts = append(parts, "obfs-host="+h)
			}
		}
		if flavor == flavorSurge && isShadowTLS(c) {
			parts = append(parts, surgeShadowTLSParams(c)...)
		}
		if cb(c, "tfo") {
			parts = append(parts, "tfo=true")
		}
		return head + strings.Join(parts, ", "), ""

	case "vmess":
		parts := []string{"vmess", server, port, "username=" + cs(c, "uuid")}
		if ci(c, "alterId") == 0 {
			parts = append(parts, "vmess-aead=true")
		}
		parts = append(parts, surgeTLSParts(c)...)
		parts = append(parts, surgeTransportParts(flavor, c)...)
		if cb(c, "udp") {
			parts = append(parts, "udp-relay=true")
		}
		if cb(c, "tfo") {
			parts = append(parts, "tfo=true")
		}
		return head + strings.Join(parts, ", "), ""

	case "trojan":
		parts := []string{"trojan", server, port, "password=" + cs(c, "password")}
		if sni := getSNI(c); sni != "" {
			parts = append(parts, "sni="+sni)
		}
		if cb(c, "skip-cert-verify") {
			parts = append(parts, "skip-cert-verify=true")
		}
		parts = append(parts, surgeTransportParts(flavor, c)...)
		if cb(c, "udp") {
			parts = append(parts, "udp-relay=true")
		}
		if cb(c, "tfo") {
			parts = append(parts, "tfo=true")
		}
		return head + strings.Join(parts, ", "), ""

	case "hysteria2":
		if cb(cmap(c, "realm-opts"), "enable") {
			return "", "hysteria2 realm is not supported by the surge family"
		}
		if cs(c, "ports") != "" || cs(c, "hop-interval") != "" {
			return "", "hysteria2 port hopping is not supported by the surge family"
		}
		parts := []string{"hysteria2", server, port, "password=" + cs(c, "password")}
		if sni := getSNI(c); sni != "" {
			parts = append(parts, "sni="+sni)
		}
		if cb(c, "skip-cert-verify") {
			parts = append(parts, "skip-cert-verify=true")
		}
		obfsParts, reason := surgeHysteria2ObfsParts(flavor, c)
		if reason != "" {
			return "", reason
		}
		parts = append(parts, obfsParts...)
		return head + strings.Join(parts, ", "), ""

	case "hysteria":
		if flavor != flavorShadowrocket {
			return "", "hysteria is Shadowrocket-only"
		}
		parts := []string{"hysteria", server, port}
		if auth := cs(c, "auth-str"); auth != "" {
			parts = append(parts, "auth="+auth)
		}
		if up := cs(c, "up"); up != "" {
			parts = append(parts, "upmbps="+up)
		}
		if down := cs(c, "down"); down != "" {
			parts = append(parts, "downmbps="+down)
		}
		if sni := getSNI(c); sni != "" {
			parts = append(parts, "peer="+sni)
		}
		if cb(c, "skip-cert-verify") {
			parts = append(parts, "skip-cert-verify=true")
		}
		if obfs := cs(c, "obfs"); obfs != "" {
			parts = append(parts, "obfs="+obfs)
		}
		if alpn := joinAny(c["alpn"]); alpn != "" {
			parts = append(parts, "alpn="+alpn)
		}
		if proto := cs(c, "protocol"); proto != "" {
			parts = append(parts, "protocol="+proto)
		}
		if cb(c, "tfo") {
			parts = append(parts, "tfo=true")
		}
		return head + strings.Join(parts, ", "), ""

	case "vless":
		parts := []string{"vless", server, port, "username=" + cs(c, "uuid")}
		ro := cmap(c, "reality-opts")
		if len(ro) > 0 && flavor == flavorSurge {
			// Surge turns REALITY on with reality-public-key and treats it as
			// TLS; writing tls=true alongside it is not needed.
			if sni := getSNI(c); sni != "" {
				parts = append(parts, "sni="+sni)
			}
			if cb(c, "skip-cert-verify") {
				parts = append(parts, "skip-cert-verify=true")
			}
			if pbk := cs(ro, "public-key"); pbk != "" {
				parts = append(parts, "reality-public-key="+pbk)
			}
			if sid := cs(ro, "short-id"); sid != "" {
				parts = append(parts, "reality-short-id="+sid)
			}
		} else {
			parts = append(parts, surgeTLSParts(c)...)
			if flavor == flavorShadowrocket && len(ro) > 0 {
				parts = append(parts, "reality=true")
				if pbk := cs(ro, "public-key"); pbk != "" {
					parts = append(parts, "public-key="+pbk)
				}
				if sid := cs(ro, "short-id"); sid != "" {
					parts = append(parts, "short-id="+sid)
				}
				if fp := cs(c, "client-fingerprint"); fp != "" {
					parts = append(parts, "fingerprint="+fp)
				}
			}
		}
		if flow := cs(c, "flow"); flow != "" {
			parts = append(parts, "flow="+flow)
		}
		parts = append(parts, surgeTransportParts(flavor, c)...)
		if cb(c, "udp") {
			parts = append(parts, "udp-relay=true")
		}
		if cb(c, "tfo") {
			parts = append(parts, "tfo=true")
		}
		return head + strings.Join(parts, ", "), ""

	case "tuic":
		if flavor == flavorSurge {
			// Surge v5 is tuic-v5 with uuid+password; v4 is the token form.
			if n.Version == 4 {
				parts := []string{"tuic", server, port, "token=" + cs(c, "password")}
				parts = append(parts, surgeTUICTLSParts(c)...)
				return head + strings.Join(parts, ", "), ""
			}
			parts := []string{"tuic-v5", server, port, "uuid=" + cs(c, "uuid"), "password=" + cs(c, "password")}
			parts = append(parts, surgeTUICTLSParts(c)...)
			return head + strings.Join(parts, ", "), ""
		}
		if n.Version == 4 {
			return "", "TUIC v4 is not supported"
		}
		// Shadowrocket's TUIC v5 vocabulary: the UUID is `user` and UDP is the
		// numeric `udp=1`. TLS keys stay Surge-compatible.
		parts := []string{
			"tuic", server, port,
			"password=" + cs(c, "password"),
			"user=" + cs(c, "uuid"),
		}
		if sni := getSNI(c); sni != "" {
			parts = append(parts, "sni="+sni)
		}
		if cb(c, "skip-cert-verify") {
			parts = append(parts, "skip-cert-verify=true")
		}
		if alpn := joinAny(c["alpn"]); alpn != "" {
			parts = append(parts, "alpn="+alpn)
		}
		parts = append(parts, "udp=1")
		return head + strings.Join(parts, ", "), ""

	case "wireguard":
		if hasAmneziaWG(c) {
			return "", "AWG obfuscation is not supported"
		}
		if flavor == flavorSurge {
			return r.surgeWireGuardPolicy(n)
		}
		parts := []string{"wireguard", server, port}
		if priv := cs(c, "private-key"); priv != "" {
			parts = append(parts, "private-key="+priv)
		}
		if pub := cs(c, "public-key"); pub != "" {
			parts = append(parts, "public-key="+pub)
		}
		if ip := cs(c, "ip"); ip != "" {
			parts = append(parts, "ip="+ip)
		}
		if ipv6 := cs(c, "ipv6"); ipv6 != "" {
			parts = append(parts, "ipv6="+ipv6)
		}
		if psk := cs(c, "pre-shared-key"); psk != "" {
			parts = append(parts, "preshared-key="+psk)
		}
		if mtu := ci(c, "mtu"); mtu > 0 {
			parts = append(parts, "mtu="+strconv.Itoa(mtu))
		}
		if rsv := parseReserved(c["reserved"]); len(rsv) > 0 {
			var rsvStrs []string
			for _, r := range rsv {
				rsvStrs = append(rsvStrs, strconv.Itoa(r))
			}
			parts = append(parts, "reserved="+strings.Join(rsvStrs, ","))
		}
		return head + strings.Join(parts, ", "), ""

	case "socks5", "socks":
		parts := []string{"socks5", server, port}
		if u := cs(c, "username"); u != "" {
			parts = append(parts, "username="+u)
		}
		if pw := cs(c, "password"); pw != "" {
			parts = append(parts, "password="+pw)
		}
		if cb(c, "udp") {
			parts = append(parts, "udp-relay=true")
		}
		if cb(c, "tfo") {
			parts = append(parts, "tfo=true")
		}
		return head + strings.Join(parts, ", "), ""

	case "http":
		proto := "http"
		if cb(c, "tls") {
			proto = "https"
		}
		parts := []string{proto, server, port}
		if u := cs(c, "username"); u != "" {
			parts = append(parts, "username="+u)
		}
		if pw := cs(c, "password"); pw != "" {
			parts = append(parts, "password="+pw)
		}
		if cb(c, "tls") {
			if sni := getSNI(c); sni != "" {
				parts = append(parts, "sni="+sni)
			}
			if cb(c, "skip-cert-verify") {
				parts = append(parts, "skip-cert-verify=true")
			}
		}
		if cb(c, "tfo") {
			parts = append(parts, "tfo=true")
		}
		return head + strings.Join(parts, ", "), ""

	case "snell":
		if cs(c, "psk") == "" {
			return "", "snell needs a psk"
		}
		if isShadowTLS(c) && flavor != flavorSurge {
			return "", "shadow-tls is not supported"
		}
		return head + strings.Join(surgeSnellParts(c), ", "), ""

	case "anytls":
		if flavor != flavorSurge {
			return "", "anytls is Surge-only"
		}
		if cs(c, "password") == "" {
			return "", "anytls needs a password"
		}
		return head + strings.Join(surgeAnytlsParts(c), ", "), ""

	case "ssh":
		if flavor != flavorSurge {
			return "", "ssh is Surge-only"
		}
		parts, reason := surgeSSHParts(c)
		if reason != "" {
			return "", reason
		}
		return head + strings.Join(parts, ", "), ""

	case "masque":
		if flavor != flavorSurge {
			return "", "masque is Surge-only"
		}
		return head + strings.Join(surgeMasqueParts(c), ", "), ""

	case "trusttunnel":
		if flavor != flavorSurge {
			return "", "trust-tunnel is Surge-only"
		}
		if cs(c, "username") == "" || cs(c, "password") == "" {
			return "", "trust-tunnel needs a username and password"
		}
		return head + strings.Join(surgeTrustTunnelParts(c), ", "), ""

	case "naive":
		return "", "naive is not supported by the surge family"

	case "mieru":
		return "", "mieru is not supported by the surge family"

	case "sudoku":
		return "", "sudoku is not supported by the surge family"

	case "shadowquic":
		return "", "shadowquic is not supported by the surge family"
	}
	return "", "unsupported by target"
}

// surgeTLSParts emits tls/sni/skip-cert-verify params common to vmess/vless.
func surgeTLSParts(c map[string]any) []string {
	var parts []string
	if cb(c, "tls") || len(cmap(c, "reality-opts")) > 0 {
		parts = append(parts, "tls=true")
		if sni := getSNI(c); sni != "" {
			parts = append(parts, "sni="+sni)
		}
		if cb(c, "skip-cert-verify") {
			parts = append(parts, "skip-cert-verify=true")
		}
	}
	return parts
}

// surgeWSParts emits ws=true/ws-path/ws-headers params when the node uses
// WebSocket transport.
func surgeWSParts(c map[string]any) []string {
	if cs(c, "network") != "ws" {
		return nil
	}
	ws := cmap(c, "ws-opts")
	parts := []string{"ws=true"}
	if p := cs(ws, "path"); p != "" {
		parts = append(parts, "ws-path="+p)
	}
	if hdr := cmap(ws, "headers"); hdr != nil {
		if h := cs(hdr, "Host"); h != "" {
			parts = append(parts, "ws-headers=Host:"+h)
		}
	}
	return parts
}

// loonNodeLine renders a node in Loon's proxy syntax (positional credentials,
// quoted secrets). ok is false for protocols Loon cannot express here.
func loonNodeLine(n *proxy.Proxy) (string, bool) {
	c := n.Clash
	server := cs(c, "server")
	port := strconv.Itoa(ci(c, "port"))
	head := n.Name + " = "

	switch n.Type {
	case "ss":
		parts := []string{"Shadowsocks", server, port, cs(c, "cipher"), q(cs(c, "password"))}
		if cb(c, "udp") {
			parts = append(parts, "udp=true")
		}
		if cb(c, "tfo") {
			parts = append(parts, "fast-open=true")
		}
		return head + strings.Join(parts, ","), true

	case "vmess":
		parts := []string{"vmess", server, port, firstNonEmptyStr(cs(c, "cipher"), "auto"), q(cs(c, "uuid"))}
		parts = append(parts, "transport="+firstNonEmptyStr(cs(c, "network"), "tcp"))
		parts = append(parts, loonWSParts(c)...)
		parts = append(parts, loonTLSParts(c)...)
		if cb(c, "udp") {
			parts = append(parts, "udp=true")
		}
		if cb(c, "tfo") {
			parts = append(parts, "fast-open=true")
		}
		return head + strings.Join(parts, ","), true

	case "trojan":
		parts := []string{"trojan", server, port, q(cs(c, "password"))}
		if sni := getSNI(c); sni != "" {
			parts = append(parts, "tls-name="+sni)
		}
		parts = append(parts, "transport="+firstNonEmptyStr(cs(c, "network"), "tcp"))
		parts = append(parts, loonWSParts(c)...)
		if cb(c, "skip-cert-verify") {
			parts = append(parts, "skip-cert-verify=true")
		}
		if cb(c, "udp") {
			parts = append(parts, "udp=true")
		}
		if cb(c, "tfo") {
			parts = append(parts, "fast-open=true")
		}
		return head + strings.Join(parts, ","), true

	case "vless":
		parts := []string{"VLESS", server, port, q(cs(c, "uuid"))}
		parts = append(parts, "transport="+firstNonEmptyStr(cs(c, "network"), "tcp"))
		parts = append(parts, loonWSParts(c)...)
		parts = append(parts, loonTLSParts(c)...)
		ro := cmap(c, "reality-opts")
		if len(ro) > 0 {
			if pbk := cs(ro, "public-key"); pbk != "" {
				parts = append(parts, "public-key="+q(pbk))
			}
			if sid := cs(ro, "short-id"); sid != "" {
				parts = append(parts, "short-id="+q(sid))
			}
		}
		if flow := cs(c, "flow"); flow != "" {
			parts = append(parts, "flow="+flow)
		}
		if cb(c, "udp") {
			parts = append(parts, "udp=true")
		}
		if cb(c, "tfo") {
			parts = append(parts, "fast-open=true")
		}
		return head + strings.Join(parts, ","), true

	case "hysteria2":
		if cb(cmap(c, "realm-opts"), "enable") {
			return "", false
		}
		if cs(c, "ports") != "" || cs(c, "hop-interval") != "" {
			return "", false
		}
		parts := []string{"Hysteria2", server, port, q(cs(c, "password"))}
		if sni := getSNI(c); sni != "" {
			parts = append(parts, "sni="+sni)
		}
		if cb(c, "skip-cert-verify") {
			parts = append(parts, "skip-cert-verify=true")
		}
		obfsParts, reason := surgeHysteria2ObfsParts(flavorLoon, c)
		if reason != "" {
			return "", false
		}
		parts = append(parts, obfsParts...)
		return head + strings.Join(parts, ","), true

	case "hysteria":
		parts := []string{"Hysteria", server, port}
		if auth := cs(c, "auth-str"); auth != "" {
			parts = append(parts, "auth="+q(auth))
		}
		if sni := getSNI(c); sni != "" {
			parts = append(parts, "peer="+q(sni))
		}
		if up := cs(c, "up"); up != "" {
			parts = append(parts, "upmbps="+up)
		}
		if down := cs(c, "down"); down != "" {
			parts = append(parts, "downmbps="+down)
		}
		if cb(c, "skip-cert-verify") {
			parts = append(parts, "skip-cert-verify=true")
		}
		if cb(c, "tfo") {
			parts = append(parts, "fast-open=true")
		}
		return head + strings.Join(parts, ","), true

	case "tuic":
		if n.Version == 4 {
			return "", false
		}
		parts := []string{"TUIC", server, port, q(cs(c, "uuid")), q(cs(c, "password"))}
		if sni := getSNI(c); sni != "" {
			parts = append(parts, "sni="+sni)
		}
		if alpn := joinAny(c["alpn"]); alpn != "" {
			parts = append(parts, "alpn="+alpn)
		}
		if cb(c, "skip-cert-verify") {
			parts = append(parts, "skip-cert-verify=true")
		}
		if cb(c, "tfo") {
			parts = append(parts, "fast-open=true")
		}
		return head + strings.Join(parts, ","), true

	case "wireguard":
		if hasAmneziaWG(c) {
			return "", false
		}
		parts := []string{"WireGuard", server, port, "private-key=" + q(cs(c, "private-key")), "public-key=" + q(cs(c, "public-key"))}
		if ip := cs(c, "ip"); ip != "" {
			parts = append(parts, "ip="+ip)
		}
		if psk := cs(c, "pre-shared-key"); psk != "" {
			parts = append(parts, "preshared-key="+q(psk))
		}
		if mtu := ci(c, "mtu"); mtu > 0 {
			parts = append(parts, "mtu="+strconv.Itoa(mtu))
		}
		if rsv := parseReserved(c["reserved"]); len(rsv) > 0 {
			var rsvStrs []string
			for _, r := range rsv {
				rsvStrs = append(rsvStrs, strconv.Itoa(r))
			}
			parts = append(parts, "reserved="+strings.Join(rsvStrs, ","))
		}
		return head + strings.Join(parts, ","), true

	case "socks5", "socks":
		parts := []string{"SOCKS5", server, port}
		u := cs(c, "username")
		pw := cs(c, "password")
		if u != "" || pw != "" {
			parts = append(parts, q(u), q(pw))
		}
		if cb(c, "udp") {
			parts = append(parts, "udp=true")
		}
		if cb(c, "tfo") {
			parts = append(parts, "fast-open=true")
		}
		return head + strings.Join(parts, ","), true

	case "http":
		parts := []string{"http", server, port}
		u := cs(c, "username")
		pw := cs(c, "password")
		if u != "" || pw != "" {
			parts = append(parts, q(u), q(pw))
		}
		if cb(c, "tls") {
			parts = append(parts, "over-tls=true")
			if sni := getSNI(c); sni != "" {
				parts = append(parts, "tls-name="+sni)
			}
			if cb(c, "skip-cert-verify") {
				parts = append(parts, "skip-cert-verify=true")
			}
		}
		if cb(c, "tfo") {
			parts = append(parts, "fast-open=true")
		}
		return head + strings.Join(parts, ","), true
	}
	return "", false
}

func loonWSParts(c map[string]any) []string {
	if cs(c, "network") != "ws" {
		return nil
	}
	ws := cmap(c, "ws-opts")
	var parts []string
	if p := cs(ws, "path"); p != "" {
		parts = append(parts, "path="+p)
	}
	if hdr := cmap(ws, "headers"); hdr != nil {
		if h := cs(hdr, "Host"); h != "" {
			parts = append(parts, "host="+h)
		}
	}
	return parts
}

func loonTLSParts(c map[string]any) []string {
	if !cb(c, "tls") && len(cmap(c, "reality-opts")) == 0 {
		return []string{"over-tls=false"}
	}
	parts := []string{"over-tls=true"}
	if sni := getSNI(c); sni != "" {
		parts = append(parts, "tls-name="+sni)
	}
	if cb(c, "skip-cert-verify") {
		parts = append(parts, "skip-cert-verify=true")
	}
	return parts
}

// q wraps a secret in double quotes for Loon's positional credential fields.
func q(s string) string { return "\"" + s + "\"" }
