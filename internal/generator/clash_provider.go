package generator

import (
	"context"
	"fmt"
	"strings"

	"github.com/Jungley8/subconverter-ng/internal/extconfig"
	"github.com/Jungley8/subconverter-ng/internal/matcher"
	"github.com/Jungley8/subconverter-ng/internal/proxy"
	"gopkg.in/yaml.v3"
)

// Provider health-check defaults (mihomo proxy-provider fields).
const (
	providerHealthURL      = "https://www.gstatic.com/generate_204"
	providerHealthInterval = 300
	defaultProviderIntvl   = 86400
)

// GenerateClashProvider renders a Clash.Meta config in proxy-provider mode:
// each http(s) subscription URL becomes a mihomo proxy-provider that the client
// refreshes on its own interval, while the converter only emits the skeleton —
// proxy-providers, template groups (use:/filter), and rules. Share-link url=
// entries are still fetched-free parsed and inlined as local proxies.
//
// Server-side node processing (emoji, rename, fdn, dedup) does NOT apply to
// provider payloads: the client sees the airport's raw nodes, filtered only by
// the provider's filter/exclude-filter. This is the documented tradeoff of
// delegating node fetching to mihomo.
func GenerateClashProvider(ctx context.Context, localNodes []*proxy.Proxy, cfg *extconfig.Config, f Fetcher, opts Options) (*Result, error) {
	res := &Result{ContentType: ctYAML}

	if opts.ProviderInterval <= 0 {
		opts.ProviderInterval = defaultProviderIntvl
	}

	// Local share-link nodes are real inline nodes, so server-side processing
	// (emoji, rename, fdn, dedup, remarks filters, protocol exclusion) applies to
	// them. Provider payloads are untouched because they are never parsed here.
	prepared, err := prepareNodes(localNodes, cfg, opts, res)
	if err != nil {
		return nil, err
	}
	localNodes = prepared

	proxies := make([]map[string]any, 0, len(localNodes))
	localNames := make([]string, 0, len(localNodes))
	skipped := map[string]bool{}
	for _, n := range localNodes {
		if reason := clashUnsupportedReason(n); reason != "" {
			res.SkippedNodes = append(res.SkippedNodes, n.Name+" ("+n.Type+": "+reason+")")
			skipped[n.Name] = true
			continue
		}
		proxies = append(proxies, n.Clash)
		localNames = append(localNames, n.Name)
	}
	res.NodeCount = len(proxies)

	providerNames := make([]string, 0, len(opts.ProviderURLs))
	providers := make(map[string]any, len(opts.ProviderURLs))
	for i, u := range opts.ProviderURLs {
		name := fmt.Sprintf("sub-%d", i+1)
		providerNames = append(providerNames, name)
		entry := map[string]any{
			"type":     "http",
			"url":      u,
			"interval": opts.ProviderInterval,
			"health-check": map[string]any{
				"enable":   true,
				"url":      providerHealthURL,
				"interval": providerHealthInterval,
				"lazy":     true,
			},
		}
		if opts.ProviderUA != "" {
			entry["header"] = map[string]any{"User-Agent": []string{opts.ProviderUA}}
		}
		if opts.ProviderInclude != "" {
			entry["filter"] = opts.ProviderInclude
		}
		if opts.ProviderExclude != "" {
			entry["exclude-filter"] = opts.ProviderExclude
		}
		override := map[string]any{}
		if opts.UDP {
			override["udp"] = true
		}
		if opts.TFO {
			override["tfo"] = true
		}
		if opts.SkipCertVerify {
			override["skip-cert-verify"] = true
		}
		if len(override) > 0 {
			entry["override"] = override
		}
		providers[name] = entry
	}

	groups, err := buildGroupsProvider(cfg.ProxyGroups, providerNames, localNames, res)
	if err != nil {
		return nil, err
	}
	groups = dropSkippedGroupRefs(groups, skipped, res)
	var rules []string
	var ruleProviders map[string]any
	if len(groups) == 0 {
		// No external config: without a group the config is unroutable, so
		// synthesize the minimal select + url-test pair over the providers.
		groups = defaultProviderGroups(providerNames)
		rules = []string{"MATCH,🚀 节点选择"}
		if opts.Tailscale {
			rules = append(tailscaleRuleLines(), rules...)
		}
	} else {
		if opts.UseRuleProviders {
			rules, ruleProviders, res.SkippedRules = buildRuleProviders(cfg, opts)
		} else {
			var skippedRules []string
			rules, skippedRules = buildRules(ctx, cfg, f, opts)
			res.SkippedRules = skippedRules
		}
	}

	proxiesNode, err := proxiesNode(proxies)
	if err != nil {
		return nil, err
	}

	out := defaultBase()
	out.Proxies = proxiesNode
	out.ProxyProviders = providers
	out.ProxyGroups = groups
	out.RuleProviders = ruleProviders
	out.Rules = rules

	if cfg.ClashRuleBase != "" {
		data, err := f.Get(ctx, cfg.ClashRuleBase)
		if err != nil {
			return nil, fmt.Errorf("fetch clash_rule_base: %w", err)
		}
		root, width, err := parseBase(data)
		if err != nil {
			return nil, err
		}
		providersNode, err := yamlNode(providers)
		if err != nil {
			return nil, err
		}
		groupsNode, err := yamlNode(groups)
		if err != nil {
			return nil, err
		}
		setMappingValue(root, "proxies", proxiesNode)
		setMappingValue(root, "proxy-providers", providersNode)
		setMappingValue(root, "proxy-groups", groupsNode)
		switch existing := mappingValue(root, "rules"); {
		case cfg.OverwriteRules || existing == nil:
			rulesNode, err := yamlNode(rules)
			if err != nil {
				return nil, err
			}
			setMappingValue(root, "rules", rulesNode)
			if ruleProviders != nil {
				ruleProvidersNode, err := yamlNode(ruleProviders)
				if err != nil {
					return nil, err
				}
				setMappingValue(root, "rule-providers", ruleProvidersNode)
			}
		case opts.Tailscale:
			rulesNode, err := prependRules(existing, tailscaleRuleLines())
			if err != nil {
				return nil, err
			}
			setMappingValue(root, "rules", rulesNode)
		}
		y, err := encodeBase(root, width)
		if err != nil {
			return nil, err
		}
		res.Output = unescapeUnicode(y)
		return res, nil
	}

	y, err := yaml.Marshal(out)
	if err != nil {
		return nil, err
	}
	res.Output = unescapeUnicode(y)
	return res, nil
}

// dropSkippedGroupRefs removes local node names that the provider config does
// not receive. Provider names and group references are never in skipped, so
// they survive; a group with nothing left and no provider falls back to DIRECT.
func dropSkippedGroupRefs(groups []groupOut, skipped map[string]bool, res *Result) []groupOut {
	if len(skipped) == 0 {
		return groups
	}
	for i := range groups {
		members := make([]string, 0, len(groups[i].Proxies))
		for _, m := range groups[i].Proxies {
			if !skipped[m] {
				members = append(members, m)
			}
		}
		if len(members) == 0 && len(groups[i].Use) == 0 {
			members = []string{"DIRECT"}
			res.EmptyGroups = append(res.EmptyGroups, groups[i].Name)
		}
		groups[i].Proxies = members
	}
	return groups
}

// buildGroupsProvider maps INI proxy-group definitions onto provider-mode
// groups: []Literal selectors stay in `proxies`, regex selectors become the
// group's `filter` over the referenced providers (`use:`), and are also matched
// against local inline nodes so share-link entries still join their groups.
func buildGroupsProvider(defs []extconfig.ProxyGroup, providers, localNames []string, res *Result) ([]groupOut, error) {
	groups := make([]groupOut, 0, len(defs))
	for _, d := range defs {
		g := groupOut{
			Name:      d.Name,
			Type:      d.Type,
			URL:       d.TestURL,
			Interval:  d.Interval,
			Timeout:   d.Timeout,
			Tolerance: d.Tolerance,
		}
		var filters []string
		useAll := false
		seen := map[string]bool{}
		add := func(name string) {
			if name != "" && !seen[name] {
				seen[name] = true
				g.Proxies = append(g.Proxies, name)
			}
		}
		for _, sel := range d.Selectors {
			if name, ok := extconfig.Literal(sel); ok {
				add(name)
				continue
			}
			if sel == ".*" {
				// A match-all selector means "every node", and in provider mode
				// every node means every provider: attach them all with no
				// filter. The ACL4SSR "🚀 节点选择`select`.*" group depends on it.
				useAll = true
				for _, n := range localNames {
					add(n)
				}
				continue
			}
			if strings.HasPrefix(sel, "!!") {
				return nil, fmt.Errorf("%w: proxy group %q: selector %q cannot be expressed in a provider filter", ErrConfigInvalid, d.Name, sel)
			}
			re, err := matcher.CompileClient(sel)
			if err != nil {
				return nil, fmt.Errorf("%w: proxy group %q: selector %q: %w", ErrConfigInvalid, d.Name, sel, err)
			}
			filters = append(filters, "(?:"+sel+")")
			// Local nodes matching this selector join the group inline.
			for _, n := range localNames {
				ok, err := re.Match(n)
				if err != nil {
					return nil, fmt.Errorf("%w: proxy group %q: selector %q: %w", ErrConfigInvalid, d.Name, sel, err)
				}
				if ok {
					add(n)
				}
			}
		}
		if len(filters) > 0 {
			g.Filter = strings.Join(filters, "|")
		}
		if len(providers) > 0 && (useAll || len(filters) > 0) {
			g.Use = providers
		}
		if len(g.Proxies) == 0 && len(g.Use) == 0 {
			g.Proxies = []string{"DIRECT"}
			res.EmptyGroups = append(res.EmptyGroups, d.Name)
		}
		groups = append(groups, g)
	}
	return groups, nil
}

// defaultProviderGroups is the fallback group set when no external config
// defines any groups.
func defaultProviderGroups(providers []string) []groupOut {
	return []groupOut{
		{
			Name:    "🚀 节点选择",
			Type:    "select",
			Proxies: []string{"♻️ 自动选择", "DIRECT"},
			Use:     providers,
		},
		{
			Name:     "♻️ 自动选择",
			Type:     "url-test",
			Use:      providers,
			URL:      providerHealthURL,
			Interval: providerHealthInterval,
		},
	}
}
