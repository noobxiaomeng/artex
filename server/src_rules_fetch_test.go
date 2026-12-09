package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestExpandSrcRulesURLs(t *testing.T) {
	// 无 URL 原样返回
	in := "只收高危；无验证码不收"
	if out := expandSrcRulesURLs(in); out != in {
		t.Fatalf("plain text should pass through, got %q", out)
	}
	if !strings.Contains(htmlToText("<html><script>var x=1;</script><body><p>规则一：只收高危</p></body></html>"), "规则一") {
		t.Fatalf("htmlToText should extract text")
	}
	if strings.Contains(htmlToText("<script>var secret=1;</script>规则"), "secret") {
		t.Fatalf("script content must be stripped")
	}
}

// TestFetchRulePageGoOutboundUserAgent SRC 规则页抓取的 UA 统一走 outbound_user_agent
// 设置；没配时退回 SDK 的中性浏览器 UA，不再写死 Chrome/131。
func TestFetchRulePageGoOutboundUserAgent(t *testing.T) {
	// 页面要够长且不含错误页关键词，否则 looksLikeErrorPage 会把它当反爬页拒掉。
	page := "<html><body><p>" + strings.Repeat("只收高危漏洞，需提供可复现步骤。", 60) + "</p></body></html>"
	var gotUA string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUA = r.Header.Get("User-Agent")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(page))
	}))
	defer srv.Close()

	t.Run("配置了就带配置值", func(t *testing.T) {
		const want = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36"
		gotUA = ""
		probeUserAgent = func() string { return want }
		t.Cleanup(func() { probeUserAgent = nil })
		if _, err := fetchRulePageGo(srv.URL); err != nil {
			t.Fatalf("fetchRulePageGo: %v", err)
		}
		if gotUA != want {
			t.Fatalf("出站 UA 应用配置值，got %q want %q", gotUA, want)
		}
	})

	t.Run("没配时退回中性浏览器 UA", func(t *testing.T) {
		// 注意：SDK 的 NeutralUserAgent 与被替换掉的写死 Chrome/131 逐字节相同，所以本子用例
		// 单独存在挡不住「退回写死字面量」的回归；真正的回归护栏是上面「配置了就带配置值」——
		// 若 fetchRulePageGo 退回写死字面量，那条会红。本子用例只额外钉住「默认值不含产品标识」。
		gotUA = ""
		probeUserAgent = nil
		if _, err := fetchRulePageGo(srv.URL); err != nil {
			t.Fatalf("fetchRulePageGo: %v", err)
		}
		if gotUA != outboundUserAgentOrDefault() {
			t.Fatalf("没配时应退回 outboundUserAgentOrDefault()，got %q", gotUA)
		}
		if strings.Contains(gotUA, "artex") {
			t.Fatalf("UA 不得含产品标识: %q", gotUA)
		}
	})
}
