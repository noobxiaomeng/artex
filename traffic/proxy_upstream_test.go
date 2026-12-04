package traffic

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

// reserveLoopbackAddr 取一个当前空闲的回环端口（先监听再放开）。
func reserveLoopbackAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

// startTestProxy 在空闲端口上起一个真的录制代理。清理顺序是先进后出：
// 先停代理、再关流量库，最后才轮到 TempDir 删文件（Windows 下文件被占着是删不掉的）。
func startTestProxy(t *testing.T) *Traffic {
	t.Helper()
	addr := reserveLoopbackAddr(t)
	tr, err := Open(t.TempDir(), addr)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = tr.Close() })
	t.Cleanup(func() { _ = tr.proxy.Shutdown(context.Background()) })
	go func() { _ = tr.Start() }()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		c, derr := net.DialTimeout("tcp", addr, 200*time.Millisecond)
		if derr == nil {
			_ = c.Close()
			return tr
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("录制代理没有在 10 秒内开始监听")
	return nil
}

// 全局出口代理是 socks5:// 而 SOCKS5 握手失败时：客户端应收到 502（不是连接被掐断的
// EOF），失败回调应被触发——代理池自愈与任务重连靠这个信号。
//
// go-mitmproxy v1.9.2 在这里对空连接调 Close()，必然空指针；panic 发生在
// HTTPConnectError 回调之前，所以失败信号也发不出去（RuoJi6 上游 0fed4ba3a3，v1.9.5 修复）。
func TestSocks5UpstreamHandshakeFailureReturns502AndReports(t *testing.T) {
	tr := startTestProxy(t)
	failures := make(chan error, 4)
	tr.SetUpstreamFailureHandler(func(err error) { failures <- err })
	if err := tr.SetUpstreamProxy("socks5://" + reserveLoopbackAddr(t)); err != nil {
		t.Fatalf("SetUpstreamProxy: %v", err)
	}

	proxyURL, err := url.Parse("http://" + tr.addr)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{
		Timeout: 15 * time.Second,
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(proxyURL),
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // 只连本机的测试代理
		},
	}
	resp, err := client.Get("https://upstream-failure.invalid/")
	if err == nil {
		_ = resp.Body.Close()
		t.Fatal("上游不可用时请求不应成功")
	}
	// Go 的客户端把 CONNECT 失败的 502 报成状态短语「Bad Gateway」，不带数字。
	if msg := err.Error(); !strings.Contains(msg, "502") && !strings.Contains(msg, "Bad Gateway") {
		t.Fatalf("上游握手失败时客户端应收到 502，得到：%v", err)
	}
	select {
	case <-failures:
	case <-time.After(3 * time.Second):
		t.Fatal("失败回调没有触发：代理池自愈与任务重连收不到失败信号")
	}
}
