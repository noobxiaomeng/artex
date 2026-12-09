package server

import (
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// TestWebSearchTestProxyFallsBackToSavedOnMaskedValue 钉住「测试搜索」遇到打码代理时的回退。
//
// 设置页把 web_search_proxy 里的 userinfo 打码成 ://***@host 再回显，用户点「测试搜索」
// 时前端把这个打码值原样回传；此前 testWebSearch 直接拿它去连代理，鉴权必然失败（407），
// 用户看到「搜索测试失败」而配置本身是好的。回退口径与保存路径、testEgressProxy 一致。
func TestWebSearchTestProxyFallsBackToSavedOnMaskedValue(t *testing.T) {
	m := proxyTestManager(t)
	// 隔离库是共享的：这三个键按「存在性」还原，别留下自己的值给别家用例。
	snap := captureSettings(t, m.pg, settingWebSearchOn, settingWebSearchBackend, settingWebSearchProxy)
	t.Cleanup(func() { snap.restore(t) })
	s := &Server{m: m}
	saved := "http://user:secret@proxy.internal:3128"
	if err := m.SetWebSearch(true, "ddgs", nil, nil, &saved); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct{ name, in, want string }{
		{"打码值回退到已保存", "http://***@proxy.internal:3128", saved},
		{"三个星号以外的打码形态", "socks5://******@proxy.internal:1080", saved},
		{"未打码的新地址原样测试", "http://other:8080", "http://other:8080"},
		{"空串仍是测直连", "   ", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := s.webSearchTestProxy(tc.in); got != tc.want {
				t.Fatalf("webSearchTestProxy(%q) = %q，想要 %q", tc.in, got, tc.want)
			}
		})
	}
}

// TestTestWebSearchUsesSavedProxyForMaskedInput 端到端：请求体带打码代理时，真正发出去的
// 请求必须经过「已保存的」代理，而不是打码值本身。
//
// 判据：已保存的代理是本机一个假代理（记命中数）；打码值指向一个没人监听的端口。
// 修复后请求经假代理发出（命中数 > 0，代理回 502 让搜索失败得干脆）；没有回退时
// 请求直接打向死端口（connection refused，假代理命中数保持 0）。
func TestTestWebSearchUsesSavedProxyForMaskedInput(t *testing.T) {
	var hits atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.Error(w, "proxy refuses", http.StatusBadGateway)
	}))
	defer proxy.Close()

	// 一个确定没人监听的端口（先占用再释放）。
	dead, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddr := dead.Addr().String()
	_ = dead.Close()

	m := proxyTestManager(t)
	snap := captureSettings(t, m.pg, settingWebSearchOn, settingWebSearchBackend, settingWebSearchProxy)
	t.Cleanup(func() { snap.restore(t) })
	saved := proxy.URL
	if err := m.SetWebSearch(true, "ddgs", nil, nil, &saved); err != nil {
		t.Fatal(err)
	}
	s := &Server{m: m}

	body := `{"web_search_backend":"ddgs","web_search_proxy":"http://***@` + deadAddr + `"}`
	rec := httptest.NewRecorder()
	s.testWebSearch(rec, httptest.NewRequest(http.MethodPost, "/api/settings/web-search/test", strings.NewReader(body)))
	if rec.Code != http.StatusOK {
		t.Fatalf("testWebSearch 应永远 200，实际 %d %s", rec.Code, rec.Body.String())
	}
	if hits.Load() == 0 {
		t.Fatalf("打码代理没有回退到已保存的地址：请求没经过已保存的代理 %s（响应 %s）", proxy.URL, rec.Body.String())
	}
}
