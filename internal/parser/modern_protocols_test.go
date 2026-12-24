package parser

import (
	"encoding/base64"
	"encoding/json"
	"testing"
)

func TestParseSudokuURL(t *testing.T) {
	raw := "sudoku://secret-key@192.0.2.10:8443?aead-method=chacha20-poly1305&padding-min=5&padding-max=20&table-type=prefer_entropy&custom-tables=xpxvvpvv,vxpvvpvv&multiplex=auto&enable-pure-downlink=1&httpmask-mode=ws&httpmask-tls=1&httpmask-host=mask.test&httpmask-path-root=/api&httpmask-multiplex=on#Sudoku%20HK"
	nodes, skipped, err := Parse([]byte(raw))
	if err != nil {
		t.Fatalf("Parse error: %v", err)
	}
	if len(nodes) != 1 {
		t.Fatalf("expected 1 node, got %d (skipped=%v)", len(nodes), skipped)
	}
	n := nodes[0]
	if n.Type != "sudoku" || n.Name != "Sudoku HK" || n.Server != "192.0.2.10" || n.Port != 8443 {
		t.Fatalf("unexpected header: %+v", n)
	}
	if n.Clash["key"] != "secret-key" {
		t.Errorf("key = %v", n.Clash["key"])
	}
	if n.Clash["aead-method"] != "chacha20-poly1305" {
		t.Errorf("aead-method = %v", n.Clash["aead-method"])
	}
	if n.Clash["padding-min"] != 5 || n.Clash["padding-max"] != 20 {
		t.Errorf("padding = %v..%v", n.Clash["padding-min"], n.Clash["padding-max"])
	}
	if n.Clash["table-type"] != "prefer_entropy" {
		t.Errorf("table-type = %v", n.Clash["table-type"])
	}
	if n.Clash["multiplex"] != "auto" || n.Clash["enable-pure-downlink"] != true {
		t.Errorf("multiplex/downlink = %v / %v", n.Clash["multiplex"], n.Clash["enable-pure-downlink"])
	}
	hm, ok := n.Clash["httpmask"].(map[string]any)
	if !ok {
		t.Fatalf("httpmask missing: %#v", n.Clash)
	}
	if hm["mode"] != "ws" || hm["tls"] != true || hm["host"] != "mask.test" || hm["path-root"] != "/api" || hm["multiplex"] != "on" {
		t.Errorf("unexpected httpmask: %#v", hm)
	}
}

func TestParseSudokuShortlinkJSON(t *testing.T) {
	payload, _ := json.Marshal(map[string]any{
		"h": "192.0.2.11",
		"p": 443,
		"k": "my-key",
		"e": "aes-128-gcm",
		"a": "prefer_ascii",
		"m": "auto",
	})
	raw := "sudoku://" + base64.RawURLEncoding.EncodeToString(payload) + "#Sudoku-Short"
	nodes, skipped, err := Parse([]byte(raw))
	if err != nil {
		t.Fatalf("Parse error: %v", err)
	}
	if len(nodes) != 1 {
		t.Fatalf("expected 1 node, got %d (skipped=%v)", len(nodes), skipped)
	}
	n := nodes[0]
	if n.Type != "sudoku" || n.Name != "Sudoku-Short" || n.Server != "192.0.2.11" || n.Port != 443 {
		t.Fatalf("unexpected node: %+v", n)
	}
	if n.Clash["key"] != "my-key" || n.Clash["aead-method"] != "aes-128-gcm" || n.Clash["table-type"] != "prefer_ascii" || n.Clash["multiplex"] != "auto" {
		t.Errorf("unexpected clash fields: %#v", n.Clash)
	}
}

func TestParseShadowQUIC(t *testing.T) {
	raw := "shadowquic://alice:s3cr3t@192.0.2.20:443?sni=sq.test&alpn=h3&quic-versions=v1,v2&udp-over-stream=1&zero-rtt=1&keep-alive-interval=15000&congestion-controller=bbr&up=50+Mbps&down=200+Mbps&cwnd=32&bbr-profile=aggressive&disable-mtu-discovery=1#SQ%20JP\n" +
		"sq://bob:pw@192.0.2.21:8443?sni=sq2.test#SQ%20Alias"
	nodes, skipped, err := Parse([]byte(raw))
	if err != nil {
		t.Fatalf("Parse error: %v", err)
	}
	if len(nodes) != 2 {
		t.Fatalf("expected 2 nodes, got %d (skipped=%v)", len(nodes), skipped)
	}
	n := nodes[0]
	if n.Type != "shadowquic" || n.Name != "SQ JP" || n.Server != "192.0.2.20" || n.Port != 443 {
		t.Fatalf("unexpected node 0: %+v", n)
	}
	if n.Clash["username"] != "alice" || n.Clash["password"] != "s3cr3t" || n.Clash["sni"] != "sq.test" {
		t.Errorf("unexpected credentials/sni: %#v", n.Clash)
	}
	if n.Clash["udp-over-stream"] != true || n.Clash["zero-rtt"] != true || n.Clash["disable-mtu-discovery"] != true {
		t.Errorf("unexpected bool flags: %#v", n.Clash)
	}
	if n.Clash["keep-alive-interval"] != 15000 || n.Clash["cwnd"] != 32 || n.Clash["bbr-profile"] != "aggressive" {
		t.Errorf("unexpected tuning fields: %#v", n.Clash)
	}
	if n.Clash["up"] != "50 Mbps" || n.Clash["down"] != "200 Mbps" {
		t.Errorf("unexpected brutal fields: up=%v down=%v", n.Clash["up"], n.Clash["down"])
	}
	if nodes[1].Type != "shadowquic" || nodes[1].Name != "SQ Alias" {
		t.Errorf("unexpected sq:// alias node: %+v", nodes[1])
	}
}

func TestParseVLESSEncryption(t *testing.T) {
	encVal := "mlkem768x25519plus.native.0rtt.pubKeyBase64"
	raw := "vless://11111111-2222-3333-4444-555555555555@192.0.2.30:443?encryption=" + encVal + "&security=tls&sni=vl.test#VLESS-Enc\n" +
		"vless://11111111-2222-3333-4444-555555555555@192.0.2.31:443?encryption=none&security=tls#VLESS-None"
	nodes, _, err := Parse([]byte(raw))
	if err != nil {
		t.Fatalf("Parse error: %v", err)
	}
	if len(nodes) != 2 {
		t.Fatalf("expected 2 nodes, got %d", len(nodes))
	}
	if nodes[0].Clash["encryption"] != encVal {
		t.Errorf("encryption = %v, want %s", nodes[0].Clash["encryption"], encVal)
	}
	if _, exists := nodes[1].Clash["encryption"]; exists {
		t.Errorf("encryption=none should not be stored, got %v", nodes[1].Clash["encryption"])
	}
}

func TestParseHysteria2ModernFeatures(t *testing.T) {
	raw := "hy2://pass@192.0.2.40:443?sni=hy.test&obfs=gecko&obfs-password=gpass&minPacketSize=128&maxPacketSize=1024&mport=443-8443&hop-interval=15-30&up=50&down=200&bbr-profile=conservative&pinSHA256=AA:BB:CC#HY2-Gecko"
	nodes, skipped, err := Parse([]byte(raw))
	if err != nil {
		t.Fatalf("Parse error: %v", err)
	}
	if len(nodes) != 1 {
		t.Fatalf("expected 1 node, got %d (skipped=%v)", len(nodes), skipped)
	}
	c := nodes[0].Clash
	if c["obfs"] != "gecko" || c["obfs-password"] != "gpass" {
		t.Errorf("obfs = %v / %v", c["obfs"], c["obfs-password"])
	}
	if c["obfs-min-packet-size"] != 128 || c["obfs-max-packet-size"] != 1024 {
		t.Errorf("packet sizes = %v / %v", c["obfs-min-packet-size"], c["obfs-max-packet-size"])
	}
	if c["ports"] != "443-8443" || c["hop-interval"] != "15-30" {
		t.Errorf("ports/hop = %v / %v", c["ports"], c["hop-interval"])
	}
	if c["up"] != "50" || c["down"] != "200" || c["bbr-profile"] != "conservative" || c["fingerprint"] != "AA:BB:CC" {
		t.Errorf("extra fields = %#v", c)
	}
}

func TestParseSingboxEndpointsAndModernOutbounds(t *testing.T) {
	realmURL := "realm-server.local:8443"
	doc := `{
		"outbounds": [
			{
				"type": "hysteria2",
				"tag": "HY2-SB",
				"server": "192.0.2.40",
				"server_ports": ["443:8443", "10000:12000"],
				"hop_interval": "15s",
				"hop_interval_max": "30s",
				"up_mbps": 50,
				"down_mbps": 200,
				"bbr_profile": "aggressive",
				"password": "pw",
				"obfs": {"type": "gecko", "password": "gpw", "min_packet_size": 64, "max_packet_size": 512},
				"tls": {"enabled": true, "server_name": "hy.test"}
			},
			{
				"type": "hysteria2",
				"tag": "HY2-Realm",
				"password": "pw",
				"realm": {
					"server_url": "` + realmURL + `",
					"token": "tok123",
					"realm_id": "r1",
					"stun_servers": ["192.0.2.99:19302"]
				},
				"tls": {"enabled": true, "server_name": "realm.test"}
			},
			{
				"type": "vless",
				"tag": "VLESS-Enc-SB",
				"server": "192.0.2.30",
				"server_port": 443,
				"uuid": "11111111-2222-3333-4444-555555555555",
				"encryption": "mlkem768x25519plus.native.1rtt.abc",
				"tls": {"enabled": true, "server_name": "vl.test"}
			},
			{
				"type": "sudoku",
				"tag": "SU-SB",
				"server": "192.0.2.10",
				"server_port": 8443,
				"key": "k1",
				"aead_method": "chacha20-poly1305"
			},
			{
				"type": "shadowquic",
				"tag": "SQ-SB",
				"server": "192.0.2.20",
				"server_port": 443,
				"username": "u1",
				"password": "p1",
				"sni": "sq.test"
			}
		],
		"endpoints": [
			{
				"type": "wireguard",
				"tag": "WG-EP",
				"address": ["10.0.0.2/32", "fd00::2/128"],
				"private_key": "priv",
				"mtu": 1280,
				"peers": [
					{
						"address": "192.0.2.50",
						"port": 51820,
						"public_key": "pub",
						"allowed_ips": ["0.0.0.0/0", "::/0"]
					}
				]
			},
			{
				"type": "masque-client",
				"tag": "MQ-EP",
				"server": "192.0.2.60",
				"server_port": 443,
				"username": "u",
				"password": "p",
				"protocol": "connect-ip",
				"path": "/.well-known/masque/ip/*/*/",
				"version": 3,
				"address": ["172.16.0.2/32"],
				"mtu": 1280,
				"tls": {"enabled": true, "server_name": "mq.test"}
			}
		]
	}`
	nodes, skipped, err := Parse([]byte(doc))
	if err != nil {
		t.Fatalf("Parse error: %v", err)
	}
	if len(nodes) != 7 {
		t.Fatalf("expected 7 nodes, got %d (skipped=%v)", len(nodes), skipped)
	}
	byName := map[string]map[string]any{}
	for _, n := range nodes {
		byName[n.Name] = n.Clash
	}
	hy := byName["HY2-SB"]
	if hy["ports"] != "443-8443,10000-12000" || hy["hop-interval"] != "15-30" {
		t.Errorf("HY2-SB ports/hop = %v / %v", hy["ports"], hy["hop-interval"])
	}
	if hy["obfs"] != "gecko" || hy["obfs-min-packet-size"] != 64 || hy["obfs-max-packet-size"] != 512 {
		t.Errorf("HY2-SB obfs = %#v", hy)
	}
	if hy["bbr-profile"] != "aggressive" || hy["up"] != "50 Mbps" || hy["down"] != "200 Mbps" {
		t.Errorf("HY2-SB bbr/up/down = %#v", hy)
	}
	realm := byName["HY2-Realm"]["realm-opts"].(map[string]any)
	if realm["enable"] != true || realm["server-url"] != realmURL || realm["realm-id"] != "r1" {
		t.Errorf("HY2-Realm realm-opts = %#v", realm)
	}
	if byName["VLESS-Enc-SB"]["encryption"] != "mlkem768x25519plus.native.1rtt.abc" {
		t.Errorf("VLESS-Enc-SB encryption = %v", byName["VLESS-Enc-SB"]["encryption"])
	}
	if byName["WG-EP"]["private-key"] != "priv" || byName["WG-EP"]["public-key"] != "pub" || byName["WG-EP"]["ip"] != "10.0.0.2" {
		t.Errorf("WG-EP = %#v", byName["WG-EP"])
	}
	if byName["MQ-EP"]["type"] != "masque" || byName["MQ-EP"]["protocol"] != "connect-ip" || byName["MQ-EP"]["version"] != 3 || byName["MQ-EP"]["ip"] != "172.16.0.2" {
		t.Errorf("MQ-EP = %#v", byName["MQ-EP"])
	}
}
