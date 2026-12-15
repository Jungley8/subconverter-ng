package generator

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/Jungley8/subconverter-ng/internal/extconfig"
	"github.com/Jungley8/subconverter-ng/internal/matcher"
	"gopkg.in/yaml.v3"
)

func TestGenerateClashProvider_ProvidersAndGroups(t *testing.T) {
	const ini = `
[custom]
enable_rule_generator=true
custom_proxy_group=🚀 节点选择` + "`" + `select` + "`" + `[]♻️ 自动选择` + "`" + `[]DIRECT` + "\n" +
		`custom_proxy_group=♻️ 自动选择` + "`" + `url-test` + "`" + `.*` + "\n" +
		`custom_proxy_group=🇭🇰 香港节点` + "`" + `select` + "`" + `港|HK` + "\n"
	cfg := extconfig.Parse([]byte(ini))

	nodes, _, err := parseLinks("ss://YWVzLTI1Ni1nY206cGFzcw==@1.2.3.4:8388#HK-Test")
	if err != nil {
		t.Fatalf("parse local link: %v", err)
	}
	opts := Options{
		ProviderMode:     true,
		ProviderURLs:     []string{"https://airport.example/sub?token=x", "https://other.example/api"},
		ProviderUA:       "clash.meta/1.19.0",
		ProviderInterval: 3600,
		ProviderInclude:  "(?i)hk|港",
		ProviderExclude:  "(?i)(弃用)|(到期)",
		UDP:              true,
		SkipCertVerify:   true,
	}
	res, err := GenerateClashProvider(context.Background(), nodes, cfg, fakeFetcher{}, opts)
	if err != nil {
		t.Fatalf("GenerateClashProvider: %v", err)
	}
	cfgYAML := string(res.Output)
	for _, want := range []string{
		"proxy-providers:",
		"sub-1:",
		"sub-2:",
		"url: https://airport.example/sub?token=x",
		"interval: 3600",
		"User-Agent:",
		"- clash.meta/1.19.0",
		"filter: (?i)hk|港",
		"exclude-filter: (?i)(弃用)|(到期)",
		"udp: true",
		"skip-cert-verify: true",
		"health-check:",
		"type: ss",
	} {
		if !strings.Contains(cfgYAML, want) {
			t.Errorf("output missing %q\n%s", want, cfgYAML)
		}
	}
	if strings.Contains(cfgYAML, "proxies: []") {
		t.Errorf("empty proxies list leaked into output\n%s", cfgYAML)
	}

	// Assert the groups structurally: a global string search would pass even
	// when the providers are wired to the wrong group (or to none at all).
	var doc struct {
		ProxyGroups []struct {
			Name    string   `yaml:"name"`
			Type    string   `yaml:"type"`
			Proxies []string `yaml:"proxies"`
			Use     []string `yaml:"use"`
			Filter  string   `yaml:"filter"`
		} `yaml:"proxy-groups"`
	}
	if err := yaml.Unmarshal(res.Output, &doc); err != nil {
		t.Fatalf("invalid yaml: %v", err)
	}
	group := func(name string) (proxies, use []string, filter string) {
		t.Helper()
		for _, g := range doc.ProxyGroups {
			if g.Name == name {
				return g.Proxies, g.Use, g.Filter
			}
		}
		t.Fatalf("group %q missing from output\n%s", name, cfgYAML)
		return nil, nil, ""
	}
	wantProviders := []string{"sub-1", "sub-2"}
	// ".*" group: every provider, no filter. This is the ACL4SSR main-select
	// shape; losing `use` here sends all traffic to DIRECT.
	proxies, use, filter := group("♻️ 自动选择")
	if filter != "" {
		t.Errorf("♻️ 自动选择 filter = %q, want empty for a match-all selector", filter)
	}
	if strings.Join(use, ",") != strings.Join(wantProviders, ",") {
		t.Errorf("♻️ 自动选择 use = %v, want %v", use, wantProviders)
	}
	if len(proxies) != 1 || proxies[0] != "HK-Test" {
		t.Errorf("♻️ 自动选择 proxies = %v, want the inlined local node only", proxies)
	}
	// Region group: regex selector becomes filter + use.
	proxies, use, filter = group("🇭🇰 香港节点")
	if filter != "(?:港|HK)" {
		t.Errorf("🇭🇰 香港节点 filter = %q, want (?:港|HK)", filter)
	}
	if strings.Join(use, ",") != strings.Join(wantProviders, ",") {
		t.Errorf("🇭🇰 香港节点 use = %v, want %v", use, wantProviders)
	}
	if len(proxies) != 1 || proxies[0] != "HK-Test" {
		t.Errorf("🇭🇰 香港节点 proxies = %v, want the matching local node", proxies)
	}
	// Literal-only group: subgroup names, no provider reference.
	proxies, use, _ = group("🚀 节点选择")
	if len(use) != 0 {
		t.Errorf("🚀 节点选择 use = %v, want none (literal selectors only)", use)
	}
	if strings.Join(proxies, ",") != "♻️ 自动选择,DIRECT" {
		t.Errorf("🚀 节点选择 proxies = %v", proxies)
	}
}

// TestGenerateClashProvider_MatchAllSelectorUsesProviders pins the ACL4SSR
// "🚀 节点选择`select`.*" shape: a match-all group must reference every provider,
// not fall back to a DIRECT-only group.
func TestGenerateClashProvider_MatchAllSelectorUsesProviders(t *testing.T) {
	const ini = `
[custom]
custom_proxy_group=🚀 节点选择` + "`" + `select` + "`" + `.*` + "\n" +
		`custom_proxy_group=♻️ 自动选择` + "`" + `url-test` + "`" + `.*` + "\n"
	cfg := extconfig.Parse([]byte(ini))
	res, err := GenerateClashProvider(context.Background(), nil, cfg, fakeFetcher{}, Options{
		ProviderMode: true,
		ProviderURLs: []string{"https://airport.example/sub"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.EmptyGroups) != 0 {
		t.Errorf("EmptyGroups = %v, want none: a .* group is not empty", res.EmptyGroups)
	}
	var doc struct {
		ProxyGroups []struct {
			Name    string   `yaml:"name"`
			Proxies []string `yaml:"proxies"`
			Use     []string `yaml:"use"`
			Filter  string   `yaml:"filter"`
		} `yaml:"proxy-groups"`
	}
	if err := yaml.Unmarshal(res.Output, &doc); err != nil {
		t.Fatalf("invalid yaml: %v", err)
	}
	if len(doc.ProxyGroups) != 2 {
		t.Fatalf("groups = %d, want 2\n%s", len(doc.ProxyGroups), res.Output)
	}
	for _, g := range doc.ProxyGroups {
		if len(g.Use) != 1 || g.Use[0] != "sub-1" {
			t.Errorf("%s use = %v, want [sub-1]", g.Name, g.Use)
		}
		if g.Filter != "" {
			t.Errorf("%s filter = %q, want empty", g.Name, g.Filter)
		}
		for _, p := range g.Proxies {
			if p == "DIRECT" {
				t.Errorf("%s fell back to DIRECT: %v", g.Name, g.Proxies)
			}
		}
	}
}

func TestGenerateClashProvider_DefaultGroups(t *testing.T) {
	res, err := GenerateClashProvider(context.Background(), nil, &extconfig.Config{}, fakeFetcher{}, Options{
		ProviderMode: true,
		ProviderURLs: []string{"https://airport.example/sub"},
	})
	if err != nil {
		t.Fatalf("GenerateClashProvider: %v", err)
	}
	out := string(res.Output)
	for _, want := range []string{
		"🚀 节点选择",
		"♻️ 自动选择",
		"MATCH,🚀 节点选择",
		"interval: 86400", // default provider interval
		"type: http",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q\n%s", want, out)
		}
	}
}

// Local share-link nodes are inline nodes, so server-side processing must apply
// to them even in provider mode (the provider payloads stay untouched).
func TestGenerateClashProvider_LocalNodesArePrepared(t *testing.T) {
	nodes, _, err := parseLinks("ss://YWVzLTI1Ni1nY206cGFzcw==@1.2.3.4:8388#HK-Test")
	if err != nil {
		t.Fatalf("parse local link: %v", err)
	}
	base := Options{ProviderMode: true, ProviderURLs: []string{"https://airport.example/sub"}}

	// Remarks filter from the external config.
	exclude, err := matcher.Compile("HK")
	if err != nil {
		t.Fatal(err)
	}
	cfg := &extconfig.Config{ExcludeRemarks: []*matcher.Matcher{exclude}}
	res, err := GenerateClashProvider(context.Background(), nodes, cfg, fakeFetcher{}, base)
	if err != nil {
		t.Fatal(err)
	}
	if res.Filtered != 1 || res.NodeCount != 0 {
		t.Errorf("Filtered = %d, NodeCount = %d, want 1 and 0", res.Filtered, res.NodeCount)
	}

	// Protocol exclusion.
	opts := base
	opts.ExcludeProtocols = []string{"ss"}
	res, err = GenerateClashProvider(context.Background(), nodes, &extconfig.Config{}, fakeFetcher{}, opts)
	if err != nil {
		t.Fatal(err)
	}
	if res.ExcludedProtocols != 1 || res.NodeCount != 0 {
		t.Errorf("ExcludedProtocols = %d, NodeCount = %d, want 1 and 0", res.ExcludedProtocols, res.NodeCount)
	}
	var doc struct {
		Proxies []map[string]any `yaml:"proxies"`
	}
	if err := yaml.Unmarshal(res.Output, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Proxies) != 0 {
		t.Errorf("excluded local node leaked into proxies: %v", doc.Proxies)
	}
}

func TestGenerateClashProvider_PCREFilter(t *testing.T) {
	nodes, _, err := parseLinks("ss://YWVzLTI1Ni1nY206cGFzcw==@1.2.3.4:8388#HK-Test")
	if err != nil {
		t.Fatalf("parse local link: %v", err)
	}
	const ini = "[custom]\n" +
		"custom_proxy_group=AI节点`url-test`^(?!.*(港|(?i)HK)).*$\n"
	cfg := extconfig.Parse([]byte(ini))
	opts := Options{ProviderMode: true, ProviderURLs: []string{"https://airport.example/sub"}}
	res, err := GenerateClashProvider(context.Background(), nodes, cfg, fakeFetcher{}, opts)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Groups []struct {
			Name    string   `yaml:"name"`
			Proxies []string `yaml:"proxies"`
			Use     []string `yaml:"use"`
			Filter  string   `yaml:"filter"`
		} `yaml:"proxy-groups"`
	}
	if err := yaml.Unmarshal(res.Output, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Groups) != 1 {
		t.Fatalf("groups = %d, want 1", len(doc.Groups))
	}
	g := doc.Groups[0]
	if g.Filter != `(?:^(?!.*(港|(?i)HK)).*$)` {
		t.Errorf("filter = %q", g.Filter)
	}
	if len(g.Use) != 1 || len(g.Proxies) != 0 {
		t.Errorf("use = %v, proxies = %v; want one provider and no inline member", g.Use, g.Proxies)
	}
}

func TestGenerateClashProvider_InvalidSelector(t *testing.T) {
	cfg := extconfig.Parse([]byte("[custom]\ncustom_proxy_group=Bad`select`([\n"))
	opts := Options{ProviderMode: true, ProviderURLs: []string{"https://airport.example/sub"}}
	_, err := GenerateClashProvider(context.Background(), nil, cfg, fakeFetcher{}, opts)
	if !errors.Is(err, ErrConfigInvalid) {
		t.Fatalf("err = %v, want ErrConfigInvalid", err)
	}
}

func TestGenerateClashProvider_CustomRuleBaseKeepsLayout(t *testing.T) {
	const ini = "[custom]\n" +
		"custom_proxy_group=G`select`.*\n" +
		"clash_rule_base=https://example.com/base.yml\n"
	cfg := extconfig.Parse([]byte(ini))
	base := "# provider base\nmixed-port: 7890\nrules:\n  - MATCH,keep\n"
	opts := Options{ProviderMode: true, ProviderURLs: []string{"https://airport.example/sub"}}
	res, err := GenerateClashProvider(context.Background(), nil, cfg, fakeFetcher{"base.yml": []byte(base)}, opts)
	if err != nil {
		t.Fatal(err)
	}
	out := string(res.Output)
	if !strings.HasPrefix(out, "# provider base\n") {
		t.Errorf("base comment lost:\n%s", out)
	}
	for _, want := range []string{"proxy-providers:\n  sub-1:\n", "proxy-groups:\n  - name: G\n", "rules:\n  - MATCH,keep\n"} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
}

func TestGenerateClashProvider_BaseTailscalePrepend(t *testing.T) {
	const ini = "[custom]\n" +
		"custom_proxy_group=G`select`.*\n" +
		"clash_rule_base=https://example.com/base.yml\n"
	cfg := extconfig.Parse([]byte(ini))
	base := "rules:\n  - MATCH,BASE\n"
	opts := Options{ProviderMode: true, ProviderURLs: []string{"https://airport.example/sub"}, Tailscale: true}
	res, err := GenerateClashProvider(context.Background(), nil, cfg, fakeFetcher{"base.yml": []byte(base)}, opts)
	if err != nil {
		t.Fatal(err)
	}
	out := string(res.Output)
	ts := strings.Index(out, "IP-CIDR,100.64.0.0/10,DIRECT,no-resolve")
	match := strings.Index(out, "MATCH,BASE")
	if ts < 0 || match < 0 || ts > match {
		t.Errorf("tailscale rules not prepended before base rules:\n%s", out)
	}
}

func TestGenerateClashProvider_RE2OnlySelectorRejected(t *testing.T) {
	cfg := extconfig.Parse([]byte("[custom]\ncustom_proxy_group=G`select`\\QHK\\E\n"))
	opts := Options{ProviderMode: true, ProviderURLs: []string{"https://airport.example/sub"}}
	_, err := GenerateClashProvider(context.Background(), nil, cfg, fakeFetcher{}, opts)
	if !errors.Is(err, ErrConfigInvalid) {
		t.Fatalf("err = %v, want ErrConfigInvalid: the client compiles filters with regexp2", err)
	}
}

func TestGenerateClashProvider_FilterFlagsStayIsolated(t *testing.T) {
	nodes, _, err := parseLinks("ss://YWVzLTI1Ni1nY206cGFzcw==@1.2.3.4:8388#HK")
	if err != nil {
		t.Fatal(err)
	}
	const ini = "[custom]\n" +
		"custom_proxy_group=G`select`(?i)us`hk\n"
	cfg := extconfig.Parse([]byte(ini))
	opts := Options{ProviderMode: true, ProviderURLs: []string{"https://airport.example/sub"}}
	res, err := GenerateClashProvider(context.Background(), nodes, cfg, fakeFetcher{}, opts)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Groups []struct {
			Proxies []string `yaml:"proxies"`
			Filter  string   `yaml:"filter"`
		} `yaml:"proxy-groups"`
	}
	if err := yaml.Unmarshal(res.Output, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Groups) != 1 {
		t.Fatalf("groups = %d, want 1", len(doc.Groups))
	}
	g := doc.Groups[0]
	if g.Filter != "(?:(?i)us)|(?:hk)" {
		t.Errorf("filter = %q, want each selector wrapped", g.Filter)
	}
	for _, p := range g.Proxies {
		if p == "HK" {
			t.Errorf("(?i) from the first selector leaked onto the second: %v", g.Proxies)
		}
	}
}

func TestGenerateClashProvider_TFOOverride(t *testing.T) {
	resOn, err := GenerateClashProvider(context.Background(), nil, &extconfig.Config{}, fakeFetcher{}, Options{
		ProviderMode: true,
		ProviderURLs: []string{"https://airport.example/sub"},
		TFO:          true,
	})
	if err != nil {
		t.Fatal(err)
	}
	var docOn struct {
		ProxyProviders map[string]struct {
			Override map[string]any `yaml:"override"`
		} `yaml:"proxy-providers"`
	}
	if err := yaml.Unmarshal(resOn.Output, &docOn); err != nil {
		t.Fatal(err)
	}
	if docOn.ProxyProviders["sub-1"].Override["tfo"] != true {
		t.Errorf("override = %v, want tfo: true", docOn.ProxyProviders["sub-1"].Override)
	}

	resOff, err := GenerateClashProvider(context.Background(), nil, &extconfig.Config{}, fakeFetcher{}, Options{
		ProviderMode: true,
		ProviderURLs: []string{"https://airport.example/sub"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(resOff.Output), "tfo:") {
		t.Errorf("tfo leaked when TFO is false:\n%s", resOff.Output)
	}
}

func TestGenerateClashProvider_UseRuleProviders(t *testing.T) {
	const ini = "[custom]\n" +
		"enable_rule_generator=true\n" +
		"custom_proxy_group=🚀 Proxy`select`.*\n" +
		"ruleset=🚀 Proxy,https://example.com/rules/proxy.list\n" +
		"ruleset=🚀 Proxy,[]FINAL\n"
	cfg := extconfig.Parse([]byte(ini))
	res, err := GenerateClashProvider(context.Background(), nil, cfg, fakeFetcher{}, Options{
		ProviderMode:     true,
		ProviderURLs:     []string{"https://airport.example/sub"},
		UseRuleProviders: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		RuleProviders map[string]map[string]any `yaml:"rule-providers"`
		Rules         []string                  `yaml:"rules"`
	}
	if err := yaml.Unmarshal(res.Output, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.RuleProviders) != 1 || doc.RuleProviders["provider_1"]["url"] != "https://example.com/rules/proxy.list" {
		t.Errorf("rule-providers = %v, want provider_1 for proxy.list", doc.RuleProviders)
	}
	joined := strings.Join(doc.Rules, "\n")
	if !strings.Contains(joined, "RULE-SET,provider_1,🚀 Proxy") || !strings.Contains(joined, "MATCH,🚀 Proxy") {
		t.Errorf("rules missing RULE-SET or MATCH:\n%s", joined)
	}

	const iniWithBase = ini + "overwrite_original_rules=true\nclash_rule_base=https://example.com/base.yml\n"
	cfgBase := extconfig.Parse([]byte(iniWithBase))
	base := "mixed-port: 7890\nrules:\n  - MATCH,BASE\n"
	resBase, err := GenerateClashProvider(context.Background(), nil, cfgBase, fakeFetcher{"base.yml": []byte(base)}, Options{
		ProviderMode:     true,
		ProviderURLs:     []string{"https://airport.example/sub"},
		UseRuleProviders: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	outBase := string(resBase.Output)
	if !strings.Contains(outBase, "rule-providers:") || !strings.Contains(outBase, "RULE-SET,provider_1,🚀 Proxy") {
		t.Errorf("clash_rule_base output missing rule-providers or RULE-SET:\n%s", outBase)
	}
}

func TestGenerateClashProvider_DefaultTailscalePrepend(t *testing.T) {
	res, err := GenerateClashProvider(context.Background(), nil, &extconfig.Config{}, fakeFetcher{}, Options{
		ProviderMode: true,
		ProviderURLs: []string{"https://airport.example/sub"},
		Tailscale:    true,
	})
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Rules []string `yaml:"rules"`
	}
	if err := yaml.Unmarshal(res.Output, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Rules) < 3 {
		t.Fatalf("rules = %v, want tailscale rules + MATCH", doc.Rules)
	}
	if doc.Rules[0] != "IP-CIDR,100.64.0.0/10,DIRECT,no-resolve" ||
		doc.Rules[1] != "IP-CIDR,fd7a:115c:a1e0::/48,DIRECT,no-resolve" ||
		doc.Rules[len(doc.Rules)-1] != "MATCH,🚀 节点选择" {
		t.Errorf("rules = %v, want tailscale DIRECT rules ahead of MATCH", doc.Rules)
	}
}
