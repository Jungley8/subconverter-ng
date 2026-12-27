package generator

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Jungley8/subconverter-ng/internal/extconfig"
	"github.com/Jungley8/subconverter-ng/internal/proxy"
)

func modernTestCfg() *extconfig.Config {
	return &extconfig.Config{
		ProxyGroups: []extconfig.ProxyGroup{
			{Name: "Proxy", Type: "select", Selectors: []string{".*"}},
		},
	}
}

func TestClashModernProtocolsAndValidation(t *testing.T) {
	su := proxy.New("sudoku", "SU-OK", "192.0.2.10", 443)
	su.Set("key", "k1")
	su.Set("aead-method", "chacha20-poly1305")

	suBad := proxy.New("sudoku", "SU-Bad", "192.0.2.10", 443)

	sq := proxy.New("shadowquic", "SQ-OK", "192.0.2.20", 443)
	sq.Set("username", "u1")
	sq.Set("password", "p1")
	sq.Set("sni", "sq.test")

	sqBad := proxy.New("shadowquic", "SQ-Bad", "192.0.2.20", 443)
	sqBad.Set("username", "u1")

	vl := proxy.New("vless", "VL-Enc", "192.0.2.30", 443)
	vl.Set("uuid", "11111111-2222-3333-4444-555555555555")
	vl.Set("encryption", "mlkem768x25519plus.native.0rtt.samplekey")
	vl.SetRaw("tls", true)

	hyRealmNoServer := proxy.New("hysteria2", "HY-Realm-NoServer", "", 0)
	hyRealmNoServer.Set("password", "pw")
	hyRealmNoServer.Set("realm-opts", map[string]any{
		"enable":     true,
		"server-url": "https://realm.example.com",
		"token":      "tok",
		"realm-id":   "r1",
	})

	res, err := GenerateClash(context.Background(), []*proxy.Proxy{su, suBad, sq, sqBad, vl, hyRealmNoServer}, modernTestCfg(), nil, Options{})
	if err != nil {
		t.Fatalf("GenerateClash error: %v", err)
	}
	if len(res.SkippedNodes) != 3 {
		t.Fatalf("expected 3 skipped nodes, got %v", res.SkippedNodes)
	}
	out := string(res.Output)
	for _, want := range []string{"type: sudoku", "key: k1", "type: shadowquic", "encryption: mlkem768x25519plus.native.0rtt.samplekey"} {
		if !strings.Contains(out, want) {
			t.Errorf("clash output missing %q:\n%s", want, out)
		}
	}
}

func TestSingboxModernProtocolsAndVersionGating(t *testing.T) {
	realmURL := "realm-server.local:8443"
	su := proxy.New("sudoku", "SU", "192.0.2.10", 443)
	su.Set("key", "k1")

	sq := proxy.New("shadowquic", "SQ", "192.0.2.20", 443)
	sq.Set("username", "u1")
	sq.Set("password", "p1")

	vlEnc := proxy.New("vless", "VL-Enc", "192.0.2.30", 443)
	vlEnc.Set("uuid", "11111111-2222-3333-4444-555555555555")
	vlEnc.Set("encryption", "mlkem768x25519plus.native.1rtt.samplekey")

	hyGecko := proxy.New("hysteria2", "HY-Gecko", "192.0.2.40", 443)
	hyGecko.Set("password", "pw")
	hyGecko.Set("obfs", "gecko")
	hyGecko.Set("obfs-password", "gpw")
	hyGecko.SetRaw("obfs-min-packet-size", 128)
	hyGecko.SetRaw("obfs-max-packet-size", 1024)
	hyGecko.Set("ports", "443-8443")
	hyGecko.Set("hop-interval", "15-30")
	hyGecko.Set("up", "50 Mbps")
	hyGecko.Set("down", "200 Mbps")
	hyGecko.Set("bbr-profile", "aggressive")

	hyRealm := proxy.New("hysteria2", "HY-Realm", "192.0.2.41", 443)
	hyRealm.Set("password", "pw")
	hyRealm.Set("realm-opts", map[string]any{
		"enable":       true,
		"server-url":   realmURL,
		"token":        "tok",
		"realm-id":     "r1",
		"stun-servers": []string{"192.0.2.99:19302"},
	})

	mq := proxy.New("masque", "MQ-115", "192.0.2.60", 443)
	mq.Set("username", "u")
	mq.Set("password", "p")
	mq.Set("protocol", "connect-ip")
	mq.Set("path", "/masque")
	mq.SetRaw("version", 3)
	mq.Set("ip", "172.16.0.2")
	mq.SetRaw("mtu", 1280)
	mq.Set("sni", "mq.test")

	nodes := []*proxy.Proxy{su, sq, vlEnc, hyGecko, hyRealm, mq}

	// 1. Default sing-box (1.14): HY-Gecko and HY-Realm emitted; SU, SQ, VL-Enc, MQ skipped.
	res14, err := GenerateSingbox(context.Background(), nodes, modernTestCfg(), nil, Options{})
	if err != nil {
		t.Fatalf("GenerateSingbox 1.14 error: %v", err)
	}
	if len(res14.SkippedNodes) != 4 {
		t.Fatalf("1.14 expected 4 skipped nodes, got %v", res14.SkippedNodes)
	}
	var conf14 map[string]any
	if err := json.Unmarshal(res14.Output, &conf14); err != nil {
		t.Fatalf("unmarshal 1.14: %v", err)
	}
	obs14 := conf14["outbounds"].([]any)
	byTag := map[string]map[string]any{}
	for _, raw := range obs14 {
		m := raw.(map[string]any)
		byTag[m["tag"].(string)] = m
	}
	g := byTag["HY-Gecko"]
	if g == nil {
		t.Fatalf("HY-Gecko missing in 1.14")
	}
	if _, hasPort := g["server_port"]; hasPort {
		t.Errorf("server_port should be omitted when server_ports is set")
	}
	if g["hop_interval"] != "15s" || g["hop_interval_max"] != "30s" || g["bbr_profile"] != "aggressive" {
		t.Errorf("HY-Gecko hop/bbr = %#v", g)
	}
	obfs := g["obfs"].(map[string]any)
	if obfs["type"] != "gecko" || obfs["min_packet_size"] != float64(128) || obfs["max_packet_size"] != float64(1024) {
		t.Errorf("HY-Gecko obfs = %#v", obfs)
	}
	r := byTag["HY-Realm"]
	if r == nil {
		t.Fatalf("HY-Realm missing in 1.14")
	}
	if _, hasServer := r["server"]; hasServer {
		t.Errorf("server should be omitted when realm is set")
	}
	if r["realm"].(map[string]any)["server_url"] != realmURL {
		t.Errorf("HY-Realm realm = %#v", r["realm"])
	}

	// 2. sing-box 1.13: HY-Gecko and HY-Realm must be skipped by version gate.
	v13 := &Version{Major: 1, Minor: 13}
	res13, err := GenerateSingbox(context.Background(), []*proxy.Proxy{hyGecko, hyRealm}, modernTestCfg(), nil, Options{TargetVersion: v13})
	if err != nil {
		t.Fatalf("GenerateSingbox 1.13 error: %v", err)
	}
	if len(res13.SkippedNodes) != 2 {
		t.Fatalf("1.13 expected 2 skipped nodes, got %v", res13.SkippedNodes)
	}

	// 3. sing-box 1.15: MASQUE emitted as masque-client endpoint.
	v15 := &Version{Major: 1, Minor: 15}
	res15, err := GenerateSingbox(context.Background(), []*proxy.Proxy{mq}, modernTestCfg(), nil, Options{TargetVersion: v15})
	if err != nil {
		t.Fatalf("GenerateSingbox 1.15 error: %v", err)
	}
	if len(res15.SkippedNodes) != 0 {
		t.Fatalf("1.15 expected 0 skipped nodes, got %v", res15.SkippedNodes)
	}
	var conf15 map[string]any
	if err := json.Unmarshal(res15.Output, &conf15); err != nil {
		t.Fatalf("unmarshal 1.15: %v", err)
	}
	eps := conf15["endpoints"].([]any)
	if len(eps) != 1 {
		t.Fatalf("expected 1 endpoint in 1.15, got %d", len(eps))
	}
	ep := eps[0].(map[string]any)
	if ep["type"] != "masque-client" || ep["tag"] != "MQ-115" || ep["protocol"] != "connect-ip" || ep["version"] != float64(3) {
		t.Errorf("unexpected masque-client endpoint: %#v", ep)
	}
}

func TestSurgeSkipsSudokuAndShadowQUIC(t *testing.T) {
	su := proxy.New("sudoku", "SU", "192.0.2.10", 443)
	su.Set("key", "k1")
	sq := proxy.New("shadowquic", "SQ", "192.0.2.20", 443)
	sq.Set("username", "u")
	sq.Set("password", "p")

	res, err := GenerateSurge(context.Background(), []*proxy.Proxy{su, sq}, modernTestCfg(), nil, Options{})
	if err != nil {
		t.Fatalf("GenerateSurge error: %v", err)
	}
	if len(res.SkippedNodes) != 2 {
		t.Fatalf("expected 2 skipped nodes, got %v", res.SkippedNodes)
	}
}

func TestV2rayShareLinkModernProtocols(t *testing.T) {
	su := proxy.New("sudoku", "SU-RT", "192.0.2.10", 8443)
	su.Set("key", "secret")
	su.Set("aead-method", "chacha20-poly1305")
	su.Set("httpmask", map[string]any{"mode": "ws", "tls": true, "host": "mask.test"})

	sq := proxy.New("shadowquic", "SQ-RT", "192.0.2.20", 443)
	sq.Set("username", "alice")
	sq.Set("password", "pass")
	sq.Set("sni", "sq.test")
	sq.Set("bbr-profile", "standard")
	sq.SetRaw("skip-cert-verify", true)

	vl := proxy.New("vless", "VL-RT", "192.0.2.30", 443)
	vl.Set("uuid", "11111111-2222-3333-4444-555555555555")
	vl.Set("encryption", "mlkem768x25519plus.native.0rtt.samplekey")
	vl.SetRaw("tls", true)

	hy := proxy.New("hysteria2", "HY-RT", "192.0.2.40", 443)
	hy.Set("password", "pw")
	hy.Set("obfs", "gecko")
	hy.Set("obfs-password", "gpw")
	hy.SetRaw("obfs-min-packet-size", 64)
	hy.SetRaw("obfs-max-packet-size", 512)
	hy.Set("ports", "443-8443")
	hy.Set("hop-interval", "15-30")

	res, err := GenerateV2ray(context.Background(), []*proxy.Proxy{su, sq, vl, hy}, modernTestCfg(), nil, Options{})
	if err != nil {
		t.Fatalf("GenerateV2ray error: %v", err)
	}
	decoded, err := base64.StdEncoding.DecodeString(string(res.Output))
	if err != nil {
		t.Fatalf("decode v2ray output: %v", err)
	}
	text := string(decoded)
	lines := strings.Split(strings.TrimSpace(text), "\n")
	if len(lines) != 4 {
		t.Fatalf("expected 4 links, got %d: %q", len(lines), text)
	}
	for _, want := range []string{
		"sudoku://secret@192.0.2.10:8443?",
		"httpmask-mode=ws",
		"shadowquic://alice:pass@192.0.2.20:443?",
		"bbr-profile=standard",
		"insecure=1",
		"encryption=mlkem768x25519plus.native.0rtt.samplekey",
		"obfs=gecko",
		"minPacketSize=64",
		"maxPacketSize=512",
		"mport=443-8443",
		"hop-interval=15-30",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("v2ray output missing %q:\n%s", want, text)
		}
	}
}

func TestAttrAndExcludeModernProtocols(t *testing.T) {
	su := proxy.New("sudoku", "SU", "192.0.2.10", 443)
	su.Set("key", "k")
	sq := proxy.New("shadowquic", "SQ", "192.0.2.20", 443)
	sq.Set("username", "u")
	sq.Set("password", "p")

	if attrTypeName(su) != "SUDOKU" || attrTypeName(sq) != "SHADOWQUIC" {
		t.Errorf("attrTypeName mismatch: %s / %s", attrTypeName(su), attrTypeName(sq))
	}
	if CanonicalProtocol("tsudoku") != "sudoku" || CanonicalProtocol("sq") != "shadowquic" {
		t.Errorf("CanonicalProtocol alias mismatch")
	}
	out, dropped := filterProtocols([]*proxy.Proxy{su, sq}, ParseProtocolSet("tsudoku,sq"))
	if dropped != 2 || len(out) != 0 {
		t.Errorf("expected both dropped, got dropped=%d len=%d", dropped, len(out))
	}
}

func TestSurgeFamilyAndQuanXSkipUnsupportedFeatures(t *testing.T) {
	vlEnc := proxy.New("vless", "VL-Enc", "192.0.2.30", 443)
	vlEnc.Set("uuid", "11111111-2222-3333-4444-555555555555")
	vlEnc.Set("encryption", "mlkem768x25519plus.native.1rtt.samplekey")
	vlEnc.SetRaw("tls", true)

	hyRealm := proxy.New("hysteria2", "HY-Realm", "192.0.2.41", 443)
	hyRealm.Set("password", "pw")
	hyRealm.Set("realm-opts", map[string]any{"enable": true, "server-url": "realm.local:8443"})

	hyHop := proxy.New("hysteria2", "HY-Hop", "192.0.2.42", 443)
	hyHop.Set("password", "pw")
	hyHop.Set("ports", "443-8443")

	nodes := []*proxy.Proxy{vlEnc, hyRealm, hyHop}
	gens := []struct {
		name string
		fn   func(context.Context, []*proxy.Proxy, *extconfig.Config, Fetcher, Options) (*Result, error)
	}{
		{"surge", GenerateSurge},
		{"shadowrocket", GenerateShadowrocket},
		{"loon", GenerateLoon},
	}
	for _, g := range gens {
		res, err := g.fn(context.Background(), nodes, modernTestCfg(), nil, Options{})
		if err != nil {
			t.Fatalf("%s error: %v", g.name, err)
		}
		if len(res.SkippedNodes) != 3 {
			t.Errorf("%s expected 3 skipped nodes, got %v", g.name, res.SkippedNodes)
		}
		out := string(res.Output)
		for _, ip := range []string{"192.0.2.30", "192.0.2.41", "192.0.2.42"} {
			if strings.Contains(out, ip) {
				t.Errorf("%s emitted node %s:\n%s", g.name, ip, out)
			}
		}
	}

	res, err := GenerateQuanX(context.Background(), []*proxy.Proxy{vlEnc}, modernTestCfg(), nil, Options{})
	if err != nil {
		t.Fatalf("quanx error: %v", err)
	}
	if len(res.SkippedNodes) != 1 {
		t.Errorf("quanx expected 1 skipped node, got %v", res.SkippedNodes)
	}
	if strings.Contains(string(res.Output), "192.0.2.30") {
		t.Errorf("quanx emitted VL-Enc:\n%s", res.Output)
	}
}
