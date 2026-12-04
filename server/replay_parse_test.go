package server

// 粘贴解析器单测：Burp 原始报文 / curl 命令 / 格式识别。
// 用例取自 zym200422/ARTEX 的 server/replay_test.go（9 个照搬），他测试数据里的内网靶场地址换成了
// 文档保留地址 192.0.2.0/24。

import (
	"strings"
	"testing"
)

func TestParseBurpRaw(t *testing.T) {
	input := "POST /pikachu/vul/sqli/sqli_str.php?name=kobe HTTP/1.1\n" +
		"Host: 192.0.2.85\n" +
		"Content-Type: application/x-www-form-urlencoded\n" +
		"Cookie: PHPSESSID=abc\n" +
		"\n" +
		"name=kobe&submit=查询"

	p, err := parseReplayInput("auto", input, "")
	if err != nil {
		t.Fatal(err)
	}
	if p.Format != "burp" {
		t.Fatalf("format = %q", p.Format)
	}
	if p.Method != "POST" || p.Scheme != "http" {
		t.Fatalf("method=%q scheme=%q", p.Method, p.Scheme)
	}
	if p.URL != "http://192.0.2.85/pikachu/vul/sqli/sqli_str.php?name=kobe" {
		t.Fatalf("url = %q", p.URL)
	}
	if p.Host != "192.0.2.85" {
		t.Fatalf("host = %q", p.Host)
	}
	if p.Body != "name=kobe&submit=查询" {
		t.Fatalf("body = %q", p.Body)
	}
	if p.Headers["Cookie"] != "PHPSESSID=abc" {
		t.Fatalf("cookie = %q", p.Headers["Cookie"])
	}
}

func TestParseBurpHTTPSAndPort(t *testing.T) {
	input := "GET /x HTTP/1.1\nHost: api.example.com:8443\n\n"
	p, err := parseReplayInput("burp", input, "https")
	if err != nil {
		t.Fatal(err)
	}
	if p.Scheme != "https" || p.URL != "https://api.example.com:8443/x" {
		t.Fatalf("scheme=%q url=%q", p.Scheme, p.URL)
	}
	if p.Host != "api.example.com" {
		t.Fatalf("host = %q", p.Host)
	}
}

func TestParseBurpMissingHost(t *testing.T) {
	if _, err := parseReplayInput("burp", "GET / HTTP/1.1\n\n", ""); err == nil {
		t.Fatal("missing Host should error")
	}
}

func TestParseCurlCommand(t *testing.T) {
	input := `curl -X POST 'http://192.0.2.85/pikachu/vul/xss/xsspost/post_login.php' ` +
		`-H 'Content-Type: application/x-www-form-urlencoded' ` +
		`-H 'Cookie: PHPSESSID=abc' ` +
		`-d 'username=lucy&password=123456'`
	p, err := parseReplayInput("auto", input, "")
	if err != nil {
		t.Fatal(err)
	}
	if p.Format != "curl" {
		t.Fatalf("format = %q", p.Format)
	}
	if p.Method != "POST" {
		t.Fatalf("method = %q", p.Method)
	}
	if p.URL != "http://192.0.2.85/pikachu/vul/xss/xsspost/post_login.php" {
		t.Fatalf("url = %q", p.URL)
	}
	if p.Body != "username=lucy&password=123456" {
		t.Fatalf("body = %q", p.Body)
	}
	if p.Host != "192.0.2.85" {
		t.Fatalf("host = %q", p.Host)
	}
}

func TestParseCurlDefaultsToPostWithBody(t *testing.T) {
	p, err := parseReplayInput("curl", `curl https://example.com/api -d 'a=1'`, "")
	if err != nil {
		t.Fatal(err)
	}
	if p.Method != "POST" || p.Scheme != "https" {
		t.Fatalf("method=%q scheme=%q", p.Method, p.Scheme)
	}
	if !strings.Contains(p.Headers["Content-Type"], "x-www-form-urlencoded") {
		t.Fatalf("content-type = %q", p.Headers["Content-Type"])
	}
}

func TestParseCurlNoURL(t *testing.T) {
	if _, err := parseReplayInput("curl", `curl -X GET`, ""); err == nil {
		t.Fatal("missing URL should error")
	}
}

func TestParseUnknownFormat(t *testing.T) {
	if _, err := parseReplayInput("postman", "whatever", ""); err == nil {
		t.Fatal("unknown format should error")
	}
}

// 回归：多段 --data-urlencode 必须按 & 连接，且值内空格不能被改写。
func TestParseCurlMultiDataUrlencode(t *testing.T) {
	input := `curl -s -X POST http://192.0.2.147/pikachu/vul/xxe/xxe_1.php ` +
		"--data-urlencode 'xml=<?xml version=\"1.0\"?><!DOCTYPE a [<!ENTITY e SYSTEM \"file:///C:/Windows/win.ini\">]><a>&e;</a>' " +
		"--data-urlencode 'submit=提交'"
	p, err := parseReplayInput("", input, "")
	if err != nil {
		t.Fatal(err)
	}
	if p.Format != "curl" {
		t.Fatalf("format = %q, want curl", p.Format)
	}
	want := `xml=<?xml version="1.0"?><!DOCTYPE a [<!ENTITY e SYSTEM "file:///C:/Windows/win.ini">]><a>&e;</a>&submit=提交`
	if p.Body != want {
		t.Fatalf("body = %q\nwant    %q", p.Body, want)
	}
	if p.Method != "POST" || p.URL != "http://192.0.2.147/pikachu/vul/xxe/xxe_1.php" {
		t.Fatalf("method=%q url=%q", p.Method, p.URL)
	}
	if strings.Contains(p.Body, "&version=") {
		t.Fatal("space inside data value was rewritten to &")
	}
}

// 回归：curl 命令即使在报文中间出现也必须识别为 curl。
func TestDetectReplayFormatCurl(t *testing.T) {
	if got := detectReplayFormat("curl -X GET http://a.com/x"); got != "curl" {
		t.Fatalf("plain curl -> %q", got)
	}
	if got := detectReplayFormat("$ curl -s http://a.com/x -d 'a=1'"); got != "curl" {
		t.Fatalf("$ curl -> %q", got)
	}
	if got := detectReplayFormat("sudo curl https://a.com/x"); got != "curl" {
		t.Fatalf("sudo curl -> %q", got)
	}
	if got := detectReplayFormat("POST /x HTTP/1.1\nHost: a.com\n\nbody"); got != "burp" {
		t.Fatalf("burp -> %q", got)
	}
	// 请求行优先：报文里含 curl 字样也不能误判
	if got := detectReplayFormat("GET /curl?id=1 HTTP/1.1\nHost: a.com\n\n"); got != "burp" {
		t.Fatalf("burp with curl in path -> %q", got)
	}
}

// 我方加的两条：输入为空要报错；解析结果要能还原成 Burp 原始报文（粘贴导入后写进编辑器的就是它）。
func TestParseReplayEmptyInput(t *testing.T) {
	if _, err := parseReplayInput("auto", "  \r\n ", ""); err == nil {
		t.Fatal("空输入应报错")
	}
}

func TestReplayParsedToRawRequest(t *testing.T) {
	input := "GET /search?q=kobe HTTP/1.1\r\nHost: 192.0.2.85:8080\r\nAccept: */*\r\n"
	p, err := parseReplayInput("auto", input, "")
	if err != nil {
		t.Fatal(err)
	}
	// 头部后面没有空行、没有正文：整段都是头。
	if p.Body != "" || p.Headers["Accept"] != "*/*" {
		t.Fatalf("body=%q headers=%v", p.Body, p.Headers)
	}
	want := "GET /search?q=kobe HTTP/1.1\nHost: 192.0.2.85:8080\nAccept: */*\n"
	if got := replayParsedToRawRequest(p); got != want {
		t.Fatalf("raw request:\n got %q\nwant %q", got, want)
	}
	// 报文里的 Host 与连接主机不同、目标是绝对地址时：请求行用 origin-form，Host 头保持原样。
	p, err = parseReplayInput("auto", "POST https://login.example.com/api/login HTTP/1.1\nHost: app.example.com\nContent-Type: application/json\n\n{\"u\":1}", "")
	if err != nil {
		t.Fatal(err)
	}
	if p.URL != "https://login.example.com/api/login" || p.Host != "login.example.com" {
		t.Fatalf("url=%q host=%q", p.URL, p.Host)
	}
	want = "POST /api/login HTTP/1.1\nHost: app.example.com\nContent-Type: application/json\n\n{\"u\":1}"
	if got := replayParsedToRawRequest(p); got != want {
		t.Fatalf("raw request:\n got %q\nwant %q", got, want)
	}
}

// 我方补的几条：同事的解析器漏掉的写法。
func TestParseCurlQuotingVariants(t *testing.T) {
	// bash 的「Copy as cURL」会给正文加 ANSI-C 引号（$'...'）。
	p, err := parseReplayInput("auto", `curl 'http://192.0.2.85/api/login' -H 'Content-Type: application/x-www-form-urlencoded' --data-raw $'user=admin&pass=1'`, "")
	if err != nil {
		t.Fatal(err)
	}
	if p.Method != "POST" || p.Body != "user=admin&pass=1" || p.Headers["Content-Type"] != "application/x-www-form-urlencoded" {
		t.Fatalf("$'…' 正文：method=%q body=%q headers=%v", p.Method, p.Body, p.Headers)
	}
	// 不带引号的 -d。
	if p, err = parseReplayInput("auto", `curl http://192.0.2.85/api/login -d a=1`, ""); err != nil || p.Method != "POST" || p.Body != "a=1" {
		t.Fatalf("不带引号的 -d：err=%v method=%q body=%q", err, p.Method, p.Body)
	}
	// 头部输出保持出现顺序；同名头合并（Cookie 用「; 」连）。
	p, err = parseReplayInput("auto", `curl http://192.0.2.85/ -H 'X-First: 1' -H 'Cookie: a=1' -H 'X-Second: 2' -H 'Cookie: b=2'`, "")
	if err != nil {
		t.Fatal(err)
	}
	want := "GET / HTTP/1.1\nX-First: 1\nCookie: a=1; b=2\nX-Second: 2\nHost: 192.0.2.85\n"
	if got := replayParsedToRawRequest(p); got != want {
		t.Fatalf("头部顺序：\n got %q\nwant %q", got, want)
	}
}

func TestParseBurpMissingBlankLineAndFoldedHeaders(t *testing.T) {
	// 头部后面漏了空行：第一条不像头部的行起算正文。
	p, err := parseReplayInput("burp", "POST /x HTTP/1.1\nHost: a.test\nContent-Type: application/x-www-form-urlencoded\nuser=admin&pass=1", "")
	if err != nil {
		t.Fatal(err)
	}
	if p.Body != "user=admin&pass=1" || p.Headers["Content-Type"] != "application/x-www-form-urlencoded" {
		t.Fatalf("漏空行：body=%q headers=%v", p.Body, p.Headers)
	}
	// 同名头合并、折行头部忽略。
	p, err = parseReplayInput("burp", "GET /x HTTP/1.1\nHost: a.test\nX-A: 1\nX-A: 2\nX-B: 3\n continued\n\n", "")
	if err != nil {
		t.Fatal(err)
	}
	if p.Headers["X-A"] != "1, 2" || p.Headers["X-B"] != "3" || p.HeaderNames[0] != "Host" {
		t.Fatalf("头部合并：headers=%v names=%v", p.Headers, p.HeaderNames)
	}
}
