// Package parser turns raw subscription payloads into proxy.Proxy values.
//
// It handles common subscription payload shapes:
//   - A ready-made Clash/Clash.Meta YAML document.
//   - A sing-box JSON configuration or outbounds array.
//   - A Surge .conf file or [Proxy] node list.
//   - A Quantumult X resource ("shadowsocks=host:port, method=..., tag=...").
//   - A base64 blob whose decoded body is a newline-separated list of share
//     links (ss://, ssr://, vmess://, vless://, trojan://, hysteria2://,
//     tuic://, etc.) or one of the structured document formats above.
//   - An ssd:// subscription (base64 JSON), the format older airports still
//     hand out.
package parser

import (
	"encoding/base64"
	"strings"

	"github.com/Jungley8/subconverter-ng/internal/proxy"
)

// lineParser parses a single share link of one protocol.
type lineParser func(uri string) (*proxy.Proxy, error)

// schemeOrder defines schemes checked in descending length order to avoid prefix ambiguities.
var schemeOrder = []string{
	"naive+https://",
	"naive+quic://",
	"shadowquic://",
	"hysteria2://",
	"hysteria://",
	"wireguard://",
	"socks5h://",
	"socks4a://",
	"socks5://",
	"socks4://",
	"socks://",
	"trojan://",
	"anytls://",
	"sudoku://",
	"snell://",
	"vmess://",
	"vless://",
	"tuic://",
	"ssh://",
	"awg://",
	"ssr://",
	"ss://",
	"hy2://",
	"hy://",
	"wg://",
	"sq://",
	"tg://socks",
}

// registry maps a URI scheme prefix to its parser.
var registry = map[string]lineParser{
	"ss://":          parseSS,
	"ssr://":         parseSSR,
	"vmess://":       parseVMess,
	"vless://":       parseVLESS,
	"trojan://":      parseTrojan,
	"hysteria2://":   parseHysteria2,
	"hy2://":         parseHysteria2,
	"hysteria://":    parseHysteria1,
	"hy://":          parseHysteria1,
	"tuic://":        parseTUIC,
	"socks://":       parseSOCKS,
	"socks5://":      parseSOCKS,
	"socks5h://":     parseSOCKS,
	"socks4://":      parseSOCKS,
	"socks4a://":     parseSOCKS,
	"tg://socks":     parseSOCKS,
	"anytls://":      parseAnyTLS,
	"sudoku://":      parseSudoku,
	"shadowquic://":  parseShadowQUIC,
	"sq://":          parseShadowQUIC,
	"snell://":       parseSnell,
	"ssh://":         parseSSH,
	"naive+https://": parseNaive,
	"naive+quic://":  parseNaive,
	"wireguard://":   parseWireGuard,
	"wg://":          parseWireGuard,
	"awg://":         parseWireGuard,
}

// matchScheme returns the registry scheme that prefixes s (matched case-insensitively),
// or "" when s is not a share link.
func matchScheme(s string) string {
	lower := strings.ToLower(s)
	for _, scheme := range schemeOrder {
		if strings.HasPrefix(lower, scheme) {
			return scheme
		}
	}
	return ""
}

// IsShareLink reports whether s is node content carried inline (a single share
// link such as "vless://uuid@host:443?...#name", or an ssd:// subscription whose
// body is the payload) rather than a URL to fetch. Callers use it to accept node
// content directly in place of subscription URLs.
func IsShareLink(s string) bool { return matchScheme(s) != "" || looksLikeSSD(s) }

// Parse decodes a subscription payload into proxy nodes. Unparseable or
// unsupported lines are skipped and returned in skipped for diagnostics; a
// non-nil error is only returned for a payload that is neither a node list nor
// a recognized subscription document format.
func Parse(payload []byte) (nodes []*proxy.Proxy, skipped []string, err error) {
	text := strings.TrimSpace(string(payload))

	// ssd:// is a whole subscription in one URI, not a line of a list.
	if nodes, skipped, ok := parseSSD(text); ok {
		return nodes, skipped, nil
	}

	// Direct document formats
	if looksLikeClashYAML(text) {
		return parseClashYAML(text)
	}
	if looksLikeSingboxJSON(text) {
		return parseSingboxJSON(text)
	}
	if looksLikeSurge(text) {
		return parseSurge(text)
	}
	if looksLikeQuanX(text) {
		return parseQuanX(text)
	}

	body := text
	if decoded, ok := tryBase64(text); ok {
		body = decoded
		// An ssd:// URI wrapped in base64 is the same whole-subscription case as
		// the direct input above.
		if nodes, skipped, ok := parseSSD(body); ok {
			return nodes, skipped, nil
		}
		if looksLikeClashYAML(body) {
			return parseClashYAML(body)
		}
		if looksLikeSingboxJSON(body) {
			return parseSingboxJSON(body)
		}
		if looksLikeSurge(body) {
			return parseSurge(body)
		}
		if looksLikeQuanX(body) {
			return parseQuanX(body)
		}
	}

	for _, raw := range strings.Split(body, "\n") {
		line := strings.TrimSpace(strings.TrimRight(raw, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		p := dispatch(line)
		if p == nil {
			skipped = append(skipped, line)
			continue
		}
		nodes = append(nodes, p)
	}
	return nodes, skipped, nil
}

func dispatch(line string) *proxy.Proxy {
	scheme := matchScheme(line)
	if scheme == "" {
		return nil
	}
	p, err := registry[scheme](line)
	if err != nil {
		return nil
	}
	return p
}

// tryBase64 decodes a subscription body that is wrapped in standard or
// URL-safe base64, with or without padding. Returns ok=false when the input is
// not base64 (i.e. it is already a plain node list or unencoded document).
func tryBase64(s string) (string, bool) {
	compact := strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == ' ' || r == '\t' {
			return -1
		}
		return r
	}, s)
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding, base64.RawStdEncoding,
		base64.URLEncoding, base64.RawURLEncoding,
	} {
		if b, err := enc.DecodeString(compact); err == nil {
			d := string(b)
			// Guard against false positives: a real subscription contains "://"
			// or matches one of the structured document formats.
			if strings.Contains(d, "://") || looksLikeClashYAML(d) || looksLikeSingboxJSON(d) || looksLikeSurge(d) || looksLikeQuanX(d) {
				return d, true
			}
		}
	}
	return "", false
}
