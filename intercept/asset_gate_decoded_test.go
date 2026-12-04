package intercept

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// 资产闸门的「解码值面」回归（2026-11-26 评审裁定，问题 9）。
//
// 背景：CheckAssetGate 原先只对 tool_input 的**原始 JSON 字节**做词法扫描
// （extractAssetCandidates，assetextract.go:42-44 “不解析结构”）。而工具执行前
// 会把 JSON 解成字面字符串再使用：Bash 解出 command 后交给 shell，WebFetch 解出
// url 后 url.Parse 再发请求。于是 `evil\u002egov\u002ecn` / `http:\/\/…` 这类
// 转义写法在原始文本里根本不是域名/URL 形态，词法扫描看不到，闸门连比对都不做。
// 裁定：闸门在原始文本候选之外，把 inputStrings 解出的每个字符串值也过一遍
// extractAssetCandidates，合并以后再判；只增不减（原始文本照旧扫）。

// assetGateWith 构造只带资产规则缓存的 Interceptor：规则已置位（assetRulesSet），
// CheckAssetGate 不会去读 DB。
func assetGateWith(rules ...db.AssetInterceptRule) *Interceptor {
	return &Interceptor{assetRules: rules, assetRulesSet: true}
}

func TestAssetGateSeesDecodedValues(t *testing.T) {
	gate := assetGateWith(
		db.AssetInterceptRule{ID: 1, Enabled: true, Kind: "fuzzy_domain", Pattern: ".gov.cn"},
		db.AssetInterceptRule{ID: 2, Enabled: true, Kind: "exact_ip", Pattern: "203.0.113.10"},
	)

	cases := []struct {
		name     string
		toolName string
		input    string
		want     bool
	}{
		{
			// 原始文本里是 `http:\/\/evil\u002egov\u002ecn\/x`：点号与斜杠都写成
			// JSON 转义，reURL/reHost 都匹配不到；解码后是 http://evil.gov.cn/x。
			name:     "Bash 命令里网址的斜杠和点号都写转义",
			toolName: "Bash",
			input:    `{"command":"curl -s http:\/\/evil\u002egov\u002ecn\/x"}`,
			want:     true,
		},
		{
			// WebFetch 原始文本里 urls/hosts/ips 全空（c.empty() 直接放行），
			// 解码后 url.Parse 用的是字面 url，请求照发。
			name:     "WebFetch 的 url 字段点号写成转义",
			toolName: "WebFetch",
			input:    `{"url":"http:\/\/evil\u002egov\u002ecn\/x"}`,
			want:     true,
		},
		{
			// 公网 IP 的每个点都写成转义：原始文本 reIPv4 零命中，解码后命中。
			name:     "target 字段的公网 IP 写成转义",
			toolName: "Bash",
			input:    `{"target":"203\u002e0\u002e113\u002e10"}`,
			want:     true,
		},
		{
			// target 里的内网域名同样用 \u002e 写点号：原始文本 reHost 零命中，
			// 解码后是 oa.intranet.gov.cn，命中的是黑名单域名规则。
			name:     "target 字段的内网域名写成转义",
			toolName: "Bash",
			input:    `{"target":"oa\u002eintranet\u002egov\u002ecn"}`,
			want:     true,
		},
		{
			// 私网 IP 仍按设计豁免（可行性分析 §10.8：资产黑名单只收公网目标，
			// 内网目标交给任务级规则与范围闸门；同一口径已被既有用例
			// TestExtractAssetCandidates/内网 IP 应跳过 钉住）。本条记录的是这条
			// 既有豁免，不是本次修复试图改变的东西：改它要连 extractAssetCandidates
			// 的 isPrivateIP 过滤与那条既有用例一起动，属于独立改动。
			name:     "私网 IP 的转义形态仍按设计豁免",
			toolName: "Bash",
			input:    `{"target":"10\u002e0\u002e0\u002e5"}`,
			want:     false,
		},
		{
			// 只增不减：明文的原始面照旧命中，不能被解码值这条路取代。
			name:     "明文形态照旧命中",
			toolName: "Bash",
			input:    `{"command":"curl -s http://evil.gov.cn/x"}`,
			want:     true,
		},
		{
			// 非 JSON 入参（裸命令）走 inputStrings 的 nil 分支，原始面照旧生效。
			name:     "非 JSON 入参照旧命中",
			toolName: "Bash",
			input:    `curl -s http://evil.gov.cn/x`,
			want:     true,
		},
		{
			name:     "无关资产两个面都不命中",
			toolName: "Bash",
			input:    `{"command":"curl -s http:\/\/safe\u002eexample\u002eorg\/x"}`,
			want:     false,
		},
		{
			// 写盘正文豁免不回潮：content 先被 stripFileContent 剥掉，解码值也只从
			// 剥离后的匹配面解出，所以正文里出现的黑名单域名不参与闸门判定
			// （证据/报告里引用 gov.cn 字样不该误拦，见 intercept.go stripFileContent 注释）。
			name:     "Write 正文里的黑名单域名仍豁免",
			toolName: "Write",
			input:    `{"file_path":"/tmp/a.md","content":"see http:\/\/evil\u002egov\u002ecn\/x"}`,
			want:     false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			msg, hit := gate.CheckAssetGate(tc.toolName, []byte(tc.input))
			if hit != tc.want {
				t.Fatalf("CheckAssetGate(%s, %s) hit=%v want=%v msg=%q", tc.toolName, tc.input, hit, tc.want, msg)
			}
		})
	}
}

// TestAssetGateDecodedValueReportsHit：命中时回带给模型看的说明里要含规则与命中值
// （仍是既有 Reason() + 目标值格式，不因新增解码值面改变文案）。
func TestAssetGateDecodedValueReportsHit(t *testing.T) {
	gate := assetGateWith(db.AssetInterceptRule{
		ID: 1, Enabled: true, Kind: "fuzzy_domain", Pattern: ".gov.cn", Note: "内置",
	})
	msg, hit := gate.CheckAssetGate("Bash", []byte(`{"command":"curl -s http:\/\/evil\u002egov\u002ecn\/x"}`))
	if !hit {
		t.Fatal("转义写法的黑名单域名必须被拦下")
	}
	for _, want := range []string{"命中资产拦截规则", "evil.gov.cn", "内置"} {
		if !strings.Contains(msg, want) {
			t.Fatalf("命中说明缺少 %q：%q", want, msg)
		}
	}
}
