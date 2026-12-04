package db

import "testing"

// TestMatchAssetRuleForGateFuzzyDomain 验证资产闸门的域名后缀匹配。
// 关键：旧 matchOne 用裸 strings.Contains，`.gov` 会命中 `evil-.gov.attacker.com`。
func TestMatchAssetRuleForGateFuzzyDomain(t *testing.T) {
	rule := AssetInterceptRule{
		Enabled: true, Kind: "fuzzy_domain", Pattern: ".gov.cn",
		Note: "[内置] 政府网站 (.gov.cn)",
	}

	hit := []string{"www.example.gov.cn", "example.gov.cn", "a.b.example.gov.cn"}
	for _, d := range hit {
		if _, ok := MatchAssetRuleForGate(rule, []string{d}, nil, nil); !ok {
			t.Errorf("应命中 %q", d)
		}
	}

	miss := []string{
		"evil-.gov.cn.attacker.com", // 旧实现会误命中
		"notgov.cn",                 // 后缀不匹配
		"example.com",
		"gov.cn.evil.com",
	}
	for _, d := range miss {
		if got, ok := MatchAssetRuleForGate(rule, []string{d}, nil, nil); ok {
			t.Errorf("不应命中 %q（实际命中 %q）", d, got)
		}
	}
}

// TestMatchAssetRuleForGateOtherKinds 确认其它 kind 仍走原逻辑。
func TestMatchAssetRuleForGateOtherKinds(t *testing.T) {
	cidr := AssetInterceptRule{Enabled: true, Kind: "cidr", Pattern: "10.0.0.0/8"}
	if _, ok := MatchAssetRuleForGate(cidr, nil, []string{"10.1.2.3"}, nil); !ok {
		t.Error("CIDR 应命中 10.1.2.3")
	}
	if _, ok := MatchAssetRuleForGate(cidr, nil, []string{"11.1.2.3"}, nil); ok {
		t.Error("CIDR 不应命中 11.1.2.3")
	}

	exact := AssetInterceptRule{Enabled: true, Kind: "exact_domain", Pattern: "blocked.com"}
	if _, ok := MatchAssetRuleForGate(exact, []string{"blocked.com"}, nil, nil); !ok {
		t.Error("exact_domain 应命中同值")
	}
	if _, ok := MatchAssetRuleForGate(exact, []string{"a.blocked.com"}, nil, nil); ok {
		t.Error("exact_domain 不应命中子域")
	}
}
