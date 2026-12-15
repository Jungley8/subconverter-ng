package parser

import (
	"encoding/base64"
	"testing"
)

func TestParserUDPFlagPreservedOnlyWhenExplicit(t *testing.T) {
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	uri := func(scheme, rest string) string { return scheme + "://" + rest }

	tests := []struct {
		name    string
		input   string
		wantUDP bool
	}{
		{
			name:    "ss without udp",
			input:   uri("ss", b64("aes-256-gcm:pw")+"@1.2.3.4:8388#SS1"),
			wantUDP: false,
		},
		{
			name:    "ss with udp=1",
			input:   uri("ss", b64("aes-256-gcm:pw")+"@1.2.3.4:8388?udp=1#SS2"),
			wantUDP: true,
		},
		{
			name:    "ssr without udp",
			input:   uri("ssr", b64("1.2.3.4:1234:origin:aes-128-cfb:plain:"+b64("pw")+"/?remarks="+b64("SSR1"))),
			wantUDP: false,
		},
		{
			name:    "ssr with udp=1",
			input:   uri("ssr", b64("1.2.3.4:1234:origin:aes-128-cfb:plain:"+b64("pw")+"/?remarks="+b64("SSR2")+"&udp=1")),
			wantUDP: true,
		},
		{
			name:    "vmess without udp",
			input:   uri("vmess", b64(`{"ps":"VM1","add":"1.2.3.4","port":443,"id":"11111111-1111-1111-1111-111111111111","aid":0}`)),
			wantUDP: false,
		},
		{
			name:    "vmess with udp=true",
			input:   uri("vmess", b64(`{"ps":"VM2","add":"1.2.3.4","port":443,"id":"11111111-1111-1111-1111-111111111111","aid":0,"udp":true}`)),
			wantUDP: true,
		},
		{
			name:    "vless without udp",
			input:   uri("vless", "11111111-1111-1111-1111-111111111111@1.2.3.4:443?type=tcp#VL1"),
			wantUDP: false,
		},
		{
			name:    "vless with udp=true",
			input:   uri("vless", "11111111-1111-1111-1111-111111111111@1.2.3.4:443?type=tcp&udp=true#VL2"),
			wantUDP: true,
		},
		{
			name:    "trojan without udp",
			input:   uri("trojan", "pw@1.2.3.4:443?sni=host.local#TR1"),
			wantUDP: false,
		},
		{
			name:    "trojan with udp=1",
			input:   uri("trojan", "pw@1.2.3.4:443?sni=host.local&udp=1#TR2"),
			wantUDP: true,
		},
		{
			name:    "socks5 without udp",
			input:   uri("socks5", "u:p@1.2.3.4:1080#SK1"),
			wantUDP: false,
		},
		{
			name:    "socks5 with udp=1",
			input:   uri("socks5", "u:p@1.2.3.4:1080?udp=1#SK2"),
			wantUDP: true,
		},
		{
			name:    "anytls without udp",
			input:   uri("anytls", "pw@1.2.3.4:443?sni=host.local#AT1"),
			wantUDP: false,
		},
		{
			name:    "anytls with udp=1",
			input:   uri("anytls", "pw@1.2.3.4:443?sni=host.local&udp=1#AT2"),
			wantUDP: true,
		},
		{
			name:    "wireguard without udp",
			input:   uri("wireguard", "priv@1.2.3.4:51820?publickey=pk#WG1"),
			wantUDP: false,
		},
		{
			name:    "wireguard with udp=true",
			input:   uri("wireguard", "priv@1.2.3.4:51820?publickey=pk&udp=true#WG2"),
			wantUDP: true,
		},
		{
			name:    "ssd without udp",
			input:   uri("ssd", b64(`{"airport":"A","port":8388,"encryption":"aes-256-gcm","password":"pw","servers":[{"server":"1.2.3.4","remarks":"SSD1"}]}`)),
			wantUDP: false,
		},
		{
			name:    "ssd with udp=true",
			input:   uri("ssd", b64(`{"airport":"A","port":8388,"encryption":"aes-256-gcm","password":"pw","servers":[{"server":"1.2.3.4","remarks":"SSD2","udp":true}]}`)),
			wantUDP: true,
		},
		{
			name:    "surge trojan without udp",
			input:   "[Proxy]\nTR1 = trojan, 1.2.3.4, 443, password=pw, sni=host.local\n",
			wantUDP: false,
		},
		{
			name:    "surge trojan with udp-relay=true",
			input:   "[Proxy]\nTR2 = trojan, 1.2.3.4, 443, password=pw, sni=host.local, udp-relay=true\n",
			wantUDP: true,
		},
		{
			name:    "ssr with udp-relay=1",
			input:   uri("ssr", b64("1.2.3.4:1234:origin:aes-128-cfb:plain:"+b64("pw")+"/?remarks="+b64("SSR3")+"&udp-relay=1")),
			wantUDP: true,
		},
		{
			name:    "vless with udp-relay=1",
			input:   uri("vless", "11111111-1111-1111-1111-111111111111@1.2.3.4:443?type=tcp&udp-relay=1#VL3"),
			wantUDP: true,
		},
		{
			name:    "trojan with udp-relay=1",
			input:   uri("trojan", "pw@1.2.3.4:443?sni=host.local&udp-relay=1#TR3"),
			wantUDP: true,
		},
		{
			name:    "socks5 with udp-relay=1",
			input:   uri("socks5", "u:p@1.2.3.4:1080?udp-relay=1#SK3"),
			wantUDP: true,
		},
		{
			name:    "anytls with udp-relay=1",
			input:   uri("anytls", "pw@1.2.3.4:443?sni=host.local&udp-relay=1#AT3"),
			wantUDP: true,
		},
		{
			name:    "quanx vmess without udp",
			input:   "vmess=1.2.3.4:443, method=auto, password=11111111-1111-1111-1111-111111111111, tag=QXV1\n",
			wantUDP: false,
		},
		{
			name:    "quanx vmess with udp-relay=true",
			input:   "vmess=1.2.3.4:443, method=auto, password=11111111-1111-1111-1111-111111111111, udp-relay=true, tag=QXV2\n",
			wantUDP: true,
		},
		{
			name:    "quanx trojan without udp",
			input:   "trojan=1.2.3.4:443, password=pw, tls-host=host.local, tag=QXT1\n",
			wantUDP: false,
		},
		{
			name:    "quanx trojan with udp-relay=true",
			input:   "trojan=1.2.3.4:443, password=pw, tls-host=host.local, udp-relay=true, tag=QXT2\n",
			wantUDP: true,
		},
		{
			name:    "quanx socks5 without udp",
			input:   "socks5=1.2.3.4:1080, username=u, password=p, tag=QXS1\n",
			wantUDP: false,
		},
		{
			name:    "quanx socks5 with udp-relay=true",
			input:   "socks5=1.2.3.4:1080, username=u, password=p, udp-relay=true, tag=QXS2\n",
			wantUDP: true,
		},
		{
			name:    "singbox trojan without udp",
			input:   `{"outbounds":[{"type":"trojan","tag":"SB1","server":"1.2.3.4","server_port":443,"password":"pw"}]}`,
			wantUDP: false,
		},
		{
			name:    "singbox trojan with udp=true",
			input:   `{"outbounds":[{"type":"trojan","tag":"SB2","server":"1.2.3.4","server_port":443,"password":"pw","udp":true}]}`,
			wantUDP: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			nodes, skipped, err := Parse([]byte(tc.input))
			if err != nil {
				t.Fatalf("Parse error: %v", err)
			}
			if len(skipped) != 0 {
				t.Fatalf("unexpected skipped: %v", skipped)
			}
			if len(nodes) != 1 {
				t.Fatalf("got %d nodes, want 1", len(nodes))
			}
			got, has := nodes[0].Clash["udp"]
			if tc.wantUDP {
				if !has || got != true {
					t.Errorf("Clash[udp] = %v (present=%v), want true", got, has)
				}
			} else if has {
				t.Errorf("Clash[udp] = %v, want omitted", got)
			}
		})
	}
}
