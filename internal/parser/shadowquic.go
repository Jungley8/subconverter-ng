package parser

import (
	"fmt"
	"net/url"
	"strconv"

	"github.com/Jungley8/subconverter-ng/internal/proxy"
)

// parseShadowQUIC handles shadowquic:// and sq:// share links.
//
//	shadowquic://username:password@host:port?sni=example.com&alpn=h3
//	            &congestion-controller=bbr&zero-rtt=1&udp-over-stream=1#name
func parseShadowQUIC(uri string) (*proxy.Proxy, error) {
	u, err := url.Parse(uri)
	if err != nil {
		return nil, fmt.Errorf("shadowquic: %w", err)
	}
	host := u.Hostname()
	port := atoiPort(u.Port())
	if host == "" || port == 0 {
		return nil, fmt.Errorf("shadowquic: missing host/port")
	}
	if u.User == nil {
		return nil, fmt.Errorf("shadowquic: missing credentials")
	}
	user := u.User.Username()
	pass, _ := u.User.Password()
	if user == "" || pass == "" {
		return nil, fmt.Errorf("shadowquic: missing username/password")
	}

	q := u.Query()
	name := fragmentName(u, fmt.Sprintf("%s:%d", host, port))

	p := proxy.New("shadowquic", name, host, port)
	p.Set("username", user)
	p.Set("password", pass)

	if sni := firstNonEmptyStr(q.Get("sni"), q.Get("peer")); sni != "" {
		p.Set("sni", sni)
	}
	if alpn := q.Get("alpn"); alpn != "" {
		p.Set("alpn", splitALPN(alpn))
	}
	if qv := firstNonEmptyStr(q.Get("quic-versions"), q.Get("quic_versions")); qv != "" {
		p.Set("quic-versions", splitCSV(qv))
	}
	if boolish(firstNonEmptyStr(q.Get("udp-over-stream"), q.Get("udp_over_stream"))) {
		p.SetRaw("udp-over-stream", true)
	}
	if boolish(firstNonEmptyStr(q.Get("zero-rtt"), q.Get("zero_rtt"))) {
		p.SetRaw("zero-rtt", true)
	}
	if v := firstNonEmptyStr(q.Get("keep-alive-interval"), q.Get("keep_alive_interval")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			p.SetRaw("keep-alive-interval", n)
		}
	}
	if cc := firstNonEmptyStr(q.Get("congestion-controller"), q.Get("congestion_control"), q.Get("cc")); cc != "" {
		p.Set("congestion-controller", cc)
	}
	if up := q.Get("up"); up != "" {
		p.Set("up", up)
	}
	if down := q.Get("down"); down != "" {
		p.Set("down", down)
	}
	if v := q.Get("cwnd"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			p.SetRaw("cwnd", n)
		}
	}
	if bp := firstNonEmptyStr(q.Get("bbr-profile"), q.Get("bbr_profile")); bp != "" {
		p.Set("bbr-profile", bp)
	}
	if boolish(firstNonEmptyStr(q.Get("disable-mtu-discovery"), q.Get("disable_mtu_discovery"))) {
		p.SetRaw("disable-mtu-discovery", true)
	}
	if boolish(firstNonEmptyStr(q.Get("insecure"), q.Get("allowInsecure"), q.Get("skip-cert-verify"))) {
		p.SetRaw("skip-cert-verify", true)
	}
	return p, nil
}
