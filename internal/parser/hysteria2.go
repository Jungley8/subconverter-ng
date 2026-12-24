package parser

import (
	"fmt"
	"net/url"
	"strconv"

	"github.com/Jungley8/subconverter-ng/internal/proxy"
)

// parseHysteria2 handles hysteria2:// and hy2:// links.
//
//	hysteria2://auth@host:port?sni=...&insecure=1&obfs=salamander
//	           &obfs-password=...&alpn=h3#name
func parseHysteria2(uri string) (*proxy.Proxy, error) {
	u, err := url.Parse(uri)
	if err != nil {
		return nil, fmt.Errorf("hysteria2: %w", err)
	}
	host := u.Hostname()
	port := atoiPort(u.Port())
	if host == "" || port == 0 {
		return nil, fmt.Errorf("hysteria2: missing host/port")
	}
	q := u.Query()
	name := fragmentName(u, fmt.Sprintf("%s:%d", host, port))

	p := proxy.New("hysteria2", name, host, port)
	// The auth/password sits in the userinfo for hy2.
	if pw := u.User.Username(); pw != "" {
		p.Set("password", pw)
	} else if auth := q.Get("auth"); auth != "" {
		p.Set("password", auth)
	}
	p.Set("sni", q.Get("sni"))
	if boolish(q.Get("insecure")) || boolish(q.Get("allowInsecure")) {
		p.SetRaw("skip-cert-verify", true)
	}
	if fp := firstNonEmptyStr(q.Get("pinSHA256"), q.Get("fingerprint")); fp != "" {
		p.Set("fingerprint", fp)
	}
	if obfs := q.Get("obfs"); obfs != "" {
		p.Set("obfs", obfs)
		p.Set("obfs-password", q.Get("obfs-password"))
		if v := firstNonEmptyStr(q.Get("minPacketSize"), q.Get("obfs-min-packet-size"), q.Get("min_packet_size")); v != "" {
			if n, err := strconv.Atoi(v); err == nil && n > 0 {
				p.SetRaw("obfs-min-packet-size", n)
			}
		}
		if v := firstNonEmptyStr(q.Get("maxPacketSize"), q.Get("obfs-max-packet-size"), q.Get("max_packet_size")); v != "" {
			if n, err := strconv.Atoi(v); err == nil && n > 0 {
				p.SetRaw("obfs-max-packet-size", n)
			}
		}
	}
	if ports := firstNonEmptyStr(q.Get("mport"), q.Get("ports")); ports != "" {
		p.Set("ports", ports)
	}
	if hi := firstNonEmptyStr(q.Get("hop-interval"), q.Get("hop_interval")); hi != "" {
		p.Set("hop-interval", hi)
	}
	if up := firstNonEmptyStr(q.Get("up"), q.Get("upmbps")); up != "" {
		p.Set("up", up)
	}
	if down := firstNonEmptyStr(q.Get("down"), q.Get("downmbps")); down != "" {
		p.Set("down", down)
	}
	if bp := firstNonEmptyStr(q.Get("bbr-profile"), q.Get("bbr_profile")); bp != "" {
		p.Set("bbr-profile", bp)
	}
	if alpn := q.Get("alpn"); alpn != "" {
		p.Set("alpn", splitALPN(alpn))
	}
	return p, nil
}
