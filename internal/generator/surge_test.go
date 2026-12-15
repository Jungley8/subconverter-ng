package generator

import (
	"context"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/Jungley8/subconverter-ng/internal/extconfig"
	"github.com/Jungley8/subconverter-ng/internal/parser"
	"github.com/Jungley8/subconverter-ng/internal/proxy"
)

// surgeNodes parses a small multi-protocol subscription into nodes.
func surgeNodes(t *testing.T) []*proxy.Proxy {
	t.Helper()
	links := []string{
		"ss://" + b64("aes-256-gcm:pass") + "@1.2.3.4:8388#HK",
		"vmess://" + b64(`{"v":"2","ps":"JP","add":"jp.example.com","port":"443","id":"uuid-1","aid":"0","scy":"auto","net":"ws","host":"jp.example.com","path":"/path","tls":"tls","sni":"jp.example.com"}`),
		"trojan://pass@sg.example.com:443?sni=sg.example.com#SG",
		"vless://uuid-2@us.example.com:443?encryption=none&security=tls&sni=us.example.com&type=tcp#US",
	}
	sub := []byte(base64.StdEncoding.EncodeToString([]byte(strings.Join(links, "\n"))))
	nodes, _, err := parser.Parse(sub)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	return nodes
}

func surgeSampleConfig() (*extconfig.Config, fakeFetcher) {
	cfg := &extconfig.Config{
		EnableRuleGenerator: true,
		ProxyGroups:         []extconfig.ProxyGroup{{Name: "Proxy", Type: "select", Selectors: []string{".*"}}},
		Rulesets: []extconfig.Ruleset{
			{Group: "Proxy", URL: "https://rules/PROXY.list"},
			{Group: "Proxy", Inline: "GEOIP,CN"},
			{Group: "Proxy", Inline: "FINAL"},
		},
	}
	f := fakeFetcher{"PROXY.list": []byte("DOMAIN-SUFFIX,google.com\nGEOSITE,google\n")}
	return cfg, f
}

func TestGenerateSurge(t *testing.T) {
	cfg, f := surgeSampleConfig()
	res, err := GenerateSurge(context.Background(), surgeNodes(t), cfg, f, Options{})
	if err != nil {
		t.Fatal(err)
	}
	out := string(res.Output)

	for _, want := range []string{
		"[Proxy]",
		"HK = ss, 1.2.3.4, 8388, encrypt-method=aes-256-gcm, password=pass",
		"JP = vmess, jp.example.com, 443, username=uuid-1, vmess-aead=true, tls=true, sni=jp.example.com, ws=true, ws-path=/path, ws-headers=Host:jp.example.com",
		"SG = trojan, sg.example.com, 443, password=pass, sni=sg.example.com",
		"[Proxy Group]",
		"Proxy = select,",
		"[Rule]",
		"DOMAIN-SUFFIX,google.com,Proxy",
		"GEOIP,CN,Proxy",
		"FINAL,Proxy",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("surge output missing %q\n---\n%s", want, out)
		}
	}

	// Surge renders raw TCP VLESS (TLS in this case).
	if !strings.Contains(out, "US = vless, us.example.com, 443, username=uuid-2, tls=true, sni=us.example.com") {
		t.Errorf("surge should emit raw vless:\n%s", out)
	}
	if len(res.SkippedNodes) != 0 {
		t.Errorf("SkippedNodes = %v, want none", res.SkippedNodes)
	}
	// GEOSITE is not a Surge rule type: dropped.
	if strings.Contains(out, "GEOSITE") {
		t.Error("GEOSITE should be dropped from surge rules")
	}
	if len(res.SkippedRules) == 0 {
		t.Error("expected GEOSITE in SkippedRules")
	}
	if res.ContentType != ctText {
		t.Errorf("content type = %q", res.ContentType)
	}
}

// TestURLRegexTargetAware locks in that a URL-REGEX rule survives to a target
// that supports it (Surge/Loon) but is dropped for Clash, which has no such
// rule type. The neutral parser must keep the type either way.
func TestURLRegexTargetAware(t *testing.T) {
	cfg := &extconfig.Config{
		EnableRuleGenerator: true,
		ProxyGroups:         []extconfig.ProxyGroup{{Name: "Proxy", Type: "select", Selectors: []string{".*"}}},
		Rulesets:            []extconfig.Ruleset{{Group: "Proxy", URL: "https://rules/AD.list"}},
	}
	f := fakeFetcher{"AD.list": []byte("URL-REGEX,^https?://ad\\.example\\.com\nDOMAIN-SUFFIX,ok.com\n")}
	nodes := surgeNodes(t)

	surge, err := GenerateSurge(context.Background(), nodes, cfg, f, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(surge.Output), "URL-REGEX,^https?://ad\\.example\\.com,Proxy") {
		t.Errorf("surge should keep URL-REGEX:\n%s", surge.Output)
	}

	clash, err := GenerateClash(context.Background(), nodes, cfg, f, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(clash.Output), "URL-REGEX") {
		t.Error("clash must not emit URL-REGEX (mihomo rejects it)")
	}
	found := false
	for _, s := range clash.SkippedRules {
		if strings.Contains(s, "URL-REGEX") {
			found = true
		}
	}
	if !found {
		t.Errorf("clash should report URL-REGEX in SkippedRules, got %v", clash.SkippedRules)
	}
}

func TestGenerateShadowrocket_VLESS(t *testing.T) {
	cfg, f := surgeSampleConfig()
	res, err := GenerateShadowrocket(context.Background(), surgeNodes(t), cfg, f, Options{})
	if err != nil {
		t.Fatal(err)
	}
	out := string(res.Output)
	if !strings.Contains(out, "US = vless, us.example.com, 443, username=uuid-2, tls=true, sni=us.example.com") {
		t.Errorf("shadowrocket should emit vless line:\n%s", out)
	}
}

func TestGenerateLoon(t *testing.T) {
	cfg, f := surgeSampleConfig()
	res, err := GenerateLoon(context.Background(), surgeNodes(t), cfg, f, Options{})
	if err != nil {
		t.Fatal(err)
	}
	out := string(res.Output)
	if !strings.Contains(out, `HK = Shadowsocks,1.2.3.4,8388,aes-256-gcm,"pass"`) {
		t.Errorf("loon ss line wrong:\n%s", out)
	}
	if !strings.Contains(out, `SG = trojan,sg.example.com,443,"pass",tls-name=sg.example.com`) {
		t.Errorf("loon trojan line wrong:\n%s", out)
	}
	if !strings.Contains(out, `US = VLESS,us.example.com,443,"uuid-2"`) {
		t.Errorf("loon vless line wrong:\n%s", out)
	}
}

func TestGenerateSurge_ListOnly_And_TFO(t *testing.T) {
	nodes := surgeNodes(t)
	res, err := GenerateSurge(context.Background(), nodes, &extconfig.Config{}, fakeFetcher{}, Options{ListOnly: true, TFO: true})
	if err != nil {
		t.Fatal(err)
	}
	out := string(res.Output)
	if !strings.HasPrefix(out, "[Proxy]\n") {
		t.Errorf("surge list must start with [Proxy]: %s", out)
	}
	if strings.Contains(out, "[General]") || strings.Contains(out, "[Proxy Group]") || strings.Contains(out, "[Rule]") {
		t.Errorf("surge list must omit other sections: %s", out)
	}
	if !strings.Contains(out, "tfo=true") {
		t.Errorf("surge should contain tfo=true: %s", out)
	}
}

func TestGenerateShadowrocket_Enhancements(t *testing.T) {
	links := []string{
		"vless://uuid-2@us.example.com:443?encryption=none&security=reality&sni=www.microsoft.com&fp=chrome&pbk=PUBKEY&sid=ab&flow=xtls-rprx-vision&type=tcp#US-REALITY",
		"tuic://uuid-3:tpass@tw.example.com:443?congestion_control=bbr&alpn=h3&sni=tw.example.com#TW-TUIC",
	}
	sub := []byte(base64.StdEncoding.EncodeToString([]byte(strings.Join(links, "\n"))))
	nodes, _, err := parser.Parse(sub)
	if err != nil {
		t.Fatal(err)
	}

	res, err := GenerateShadowrocket(context.Background(), nodes, &extconfig.Config{}, fakeFetcher{}, Options{TFO: true, ListOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	out := string(res.Output)

	// Reality
	if !strings.Contains(out, "US-REALITY = vless, us.example.com, 443, username=uuid-2, tls=true, sni=www.microsoft.com, reality=true, public-key=PUBKEY, short-id=ab, fingerprint=chrome, flow=xtls-rprx-vision, tfo=true") {
		t.Errorf("shadowrocket vless reality wrong:\n%s", out)
	}
	// TUIC v5: bare password pair, UUID as user, SNI as peer, udp=1.
	for _, want := range []string{"TW-TUIC = tuic, tw.example.com, 443, ", "user=uuid-3", "udp=1", "sni=tw.example.com", "alpn=h3"} {
		if !strings.Contains(out, want) {
			t.Errorf("shadowrocket tuic missing %q:\n%s", want, out)
		}
	}
}

func TestGenerateLoon_Enhancements(t *testing.T) {
	links := []string{
		"vless://uuid-2@us.example.com:443?encryption=none&security=reality&sni=www.microsoft.com&fp=chrome&pbk=PUBKEY&sid=ab&flow=xtls-rprx-vision&type=tcp#US-REALITY",
		"tuic://uuid-3:tpass@tw.example.com:443?congestion_control=bbr&alpn=h3&sni=tw.example.com#TW-TUIC",
		"wireguard://privkey@wg.example.com:51820?publickey=pubkey&address=10.0.0.2&presharedkey=psk&mtu=1420#WG",
	}
	sub := []byte(base64.StdEncoding.EncodeToString([]byte(strings.Join(links, "\n"))))
	nodes, _, err := parser.Parse(sub)
	if err != nil {
		t.Fatal(err)
	}

	res, err := GenerateLoon(context.Background(), nodes, &extconfig.Config{}, fakeFetcher{}, Options{TFO: true, ListOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	out := string(res.Output)

	if !strings.Contains(out, `US-REALITY = VLESS,us.example.com,443,"uuid-2",transport=tcp,over-tls=true,tls-name=www.microsoft.com,public-key="PUBKEY",short-id="ab",flow=xtls-rprx-vision,fast-open=true`) {
		t.Errorf("loon vless reality wrong:\n%s", out)
	}
	if !strings.Contains(out, `TW-TUIC = TUIC,tw.example.com,443,"uuid-3","tpass",sni=tw.example.com,alpn=h3,fast-open=true`) {
		t.Errorf("loon tuic wrong:\n%s", out)
	}
	if !strings.Contains(out, `WG = WireGuard,wg.example.com,51820,private-key="privkey",public-key="pubkey",ip=10.0.0.2,preshared-key="psk",mtu=1420`) {
		t.Errorf("loon wireguard wrong:\n%s", out)
	}
}

func TestGenerateSurgeFamily_UDP(t *testing.T) {
	findLine := func(out, prefix string) string {
		for _, line := range strings.Split(out, "\n") {
			if strings.HasPrefix(line, prefix) {
				return line
			}
		}
		return ""
	}

	t.Run("surge and shadowrocket vless udp-relay", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			gen  func(context.Context, []*proxy.Proxy, *extconfig.Config, Fetcher, Options) (*Result, error)
		}{
			{"surge", GenerateSurge},
			{"shadowrocket", GenerateShadowrocket},
		} {
			resOn, err := tc.gen(context.Background(), surgeNodes(t), &extconfig.Config{}, fakeFetcher{}, Options{ListOnly: true, UDP: true})
			if err != nil {
				t.Fatal(err)
			}
			lineOn := findLine(string(resOn.Output), "US = vless,")
			if !strings.Contains(lineOn, "udp-relay=true") {
				t.Errorf("%s vless with UDP=true missing udp-relay=true: %q", tc.name, lineOn)
			}

			resOff, err := tc.gen(context.Background(), surgeNodes(t), &extconfig.Config{}, fakeFetcher{}, Options{ListOnly: true, UDP: false})
			if err != nil {
				t.Fatal(err)
			}
			lineOff := findLine(string(resOff.Output), "US = vless,")
			if strings.Contains(lineOff, "udp-relay=true") {
				t.Errorf("%s vless with UDP=false must omit udp-relay=true: %q", tc.name, lineOff)
			}
		}
	})

	t.Run("loon vmess trojan vless udp", func(t *testing.T) {
		resOn, err := GenerateLoon(context.Background(), surgeNodes(t), &extconfig.Config{}, fakeFetcher{}, Options{ListOnly: true, UDP: true})
		if err != nil {
			t.Fatal(err)
		}
		outOn := string(resOn.Output)
		for _, prefix := range []string{"JP = vmess,", "SG = trojan,", "US = VLESS,"} {
			line := findLine(outOn, prefix)
			if !strings.Contains(line, "udp=true") {
				t.Errorf("loon %q with UDP=true missing udp=true: %q", prefix, line)
			}
		}

		resOff, err := GenerateLoon(context.Background(), surgeNodes(t), &extconfig.Config{}, fakeFetcher{}, Options{ListOnly: true, UDP: false})
		if err != nil {
			t.Fatal(err)
		}
		outOff := string(resOff.Output)
		for _, prefix := range []string{"JP = vmess,", "SG = trojan,", "US = VLESS,"} {
			line := findLine(outOff, prefix)
			if strings.Contains(line, "udp=true") {
				t.Errorf("loon %q with UDP=false must omit udp=true: %q", prefix, line)
			}
		}
	})
}
