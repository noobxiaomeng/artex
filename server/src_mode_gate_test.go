package server

import "testing"

// TestLowGateRulesAllow 锁定 SRC 模式低危闸的关键词语义：
// 正向声明收录低危才放行；否定表述（不收录/忽略低危）不放开。
func TestLowGateRulesAllow(t *testing.T) {
	cases := []struct {
		rules string
		want  bool
		note  string
	}{
		{"", false, "无规则=默认拦"},
		{"58SRC平台规则：不收录低危", false, "否定表述不放开"},
		{"低危及以下暂不收录", false, "否定变体"},
		{"收录低危漏洞", true, "正向声明"},
		{"平台低危亦可提交", true, "正向变体"},
		{"包含低危在内均收录", true, "正向包含"},
		{"仅收录中危及以上", false, "明确只收中危以上"},
	}
	for _, c := range cases {
		if got := lowGateRulesAllow(c.rules); got != c.want {
			t.Errorf("lowGateRulesAllow(%q)=%v, want %v（%s）", c.rules, got, c.want, c.note)
		}
	}
}
