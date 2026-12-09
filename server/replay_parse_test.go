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

// 回归（审计 go-server-7-k1）：curl 的 -H / -d 取值里可能带完整地址（Referer/Origin、
// 正文里的 next=https://…）。请求 URL 必须取命令行里真正的那个地址，不能取「最左的
// http(s) 串」——否则重发会把带 Cookie/Authorization 的请求发到那个主机去。
func TestParseCurlURLNotTakenFromHeaderOrBody(t *testing.T) {
	cases := []struct {
		name, input, wantURL, wantHost string
	}{
		{
			name:    "头部值里带地址（Referer）",
			input:   `curl -H 'Referer: https://evil.example/p' https://real.example/y`,
			wantURL: "https://real.example/y", wantHost: "real.example",
		},
		{
			name:    "头部值里带地址（Origin，双引号）",
			input:   `curl -H "Origin: http://evil.example" http://real.example/api`,
			wantURL: "http://real.example/api", wantHost: "real.example",
		},
		{
			name:    "正文值里带地址",
			input:   `curl -d 'next=https://evil.example/x' https://real.example/login`,
			wantURL: "https://real.example/login", wantHost: "real.example",
		},
		{
			name:    "bash 的 $'…' 引号地址",
			input:   `curl $'https://real.example/y' -H 'Accept: */*'`,
			wantURL: "https://real.example/y", wantHost: "real.example",
		},
		// 下面几组是第 2 轮复审指出的残留：短选项贴值 / 长选项等号 / 带取值的其它开关。
		{
			name:    "短选项贴单引号（-H'…'）",
			input:   `curl -H'Referer: https://evil.example/p' https://real.example/y`,
			wantURL: "https://real.example/y", wantHost: "real.example",
		},
		{
			name:    "短选项贴双引号（-H\"…\"）",
			input:   `curl -H"Referer: https://evil.example/p" https://real.example/y`,
			wantURL: "https://real.example/y", wantHost: "real.example",
		},
		{
			name:    "长选项等号（--header=…）",
			input:   `curl --header='Referer: https://evil.example/p' https://real.example/y`,
			wantURL: "https://real.example/y", wantHost: "real.example",
		},
		{
			name:    "短选项等号（-H=…）",
			input:   `curl -H='Referer: https://evil.example/p' https://real.example/y`,
			wantURL: "https://real.example/y", wantHost: "real.example",
		},
		{
			name:    "正文贴值（-d'{…}'）",
			input:   `curl -d'{"next": "https://evil.example/x"}' https://real.example/login`,
			wantURL: "https://real.example/login", wantHost: "real.example",
		},
		{
			name:    "-e / --referer（curl 专门设置 Referer 的开关）",
			input:   `curl -e 'https://evil.example/p' https://real.example/y`,
			wantURL: "https://real.example/y", wantHost: "real.example",
		},
		{
			name:    "--referer 空格形态",
			input:   `curl --referer https://evil.example/p https://real.example/y`,
			wantURL: "https://real.example/y", wantHost: "real.example",
		},
		{
			name:    "-x 代理地址（最常见的指定代理写法）",
			input:   `curl -x http://127.0.0.1:8080 https://real.example/y`,
			wantURL: "https://real.example/y", wantHost: "real.example",
		},
		{
			name:    "--proxy 带凭据",
			input:   `curl --proxy 'http://u:p@127.0.0.1:8080' https://real.example/y -H 'Cookie: a=1'`,
			wantURL: "https://real.example/y", wantHost: "real.example",
		},
		{
			name:    "-b / -A / -o 的取值是地址",
			input:   `curl -b 'https://evil.example/x' -A 'https://evil.example/y' -o https://evil.example/z https://real.example/q`,
			wantURL: "https://real.example/q", wantHost: "real.example",
		},
		{
			name:    "--url 指定的才是请求目标",
			input:   `curl -H 'X: 1' --url https://real.example/y`,
			wantURL: "https://real.example/y", wantHost: "real.example",
		},
		{
			name:    "无引号的 -H 贴值",
			input:   `curl -HReferer:https://evil.example/p https://real.example/y`,
			wantURL: "https://real.example/y", wantHost: "real.example",
		},
		{
			name:    "合并的无取值开关（-sS）不影响取址",
			input:   `curl -sS -kL https://real.example/y -d 'next=https://evil.example/x'`,
			wantURL: "https://real.example/y", wantHost: "real.example",
		},
		// 下面几组是第 3 轮复审指出的残留：合并短选项里带取值的字母（curl 的语义是
		// 从左往右，第一个带取值的字母吃掉其后全部作为取值），以及白名单漏掉的
		// 「吃掉下一个词」的长/短开关。
		{
			name:    "合并短选项 -sXPOST（= -s -X POST）",
			input:   `curl -sXPOST https://real.example/y`,
			wantURL: "https://real.example/y", wantHost: "real.example",
		},
		{
			name:    "合并短选项 -sSXPATCH",
			input:   `curl -sSXPATCH https://real.example/y`,
			wantURL: "https://real.example/y", wantHost: "real.example",
		},
		{
			name:    "合并短选项 -sXPOST 后面跟 -e 取值",
			input:   `curl -sXPOST -e https://evil.example/p https://real.example/y`,
			wantURL: "https://real.example/y", wantHost: "real.example",
		},
		{
			name:    "合并短选项 -kXPOST 后面跟 -b 取值",
			input:   `curl -kXPOST -b https://evil.example/c https://real.example/y`,
			wantURL: "https://real.example/y", wantHost: "real.example",
		},
		{
			name:    "合并短选项 -sXPOST 后面跟 --proxy",
			input:   `curl -sXPOST --proxy http://127.0.0.1:8080 https://real.example/y`,
			wantURL: "https://real.example/y", wantHost: "real.example",
		},
		{
			name:    "--doh-url 的取值是地址",
			input:   `curl --doh-url https://dns.example/dns-query https://real.example/y`,
			wantURL: "https://real.example/y", wantHost: "real.example",
		},
		{
			name:    "-K / --config 的取值是地址",
			input:   `curl -K https://evil.example/cfg https://real.example/y`,
			wantURL: "https://real.example/y", wantHost: "real.example",
		},
		{
			name:    "-D / --dump-header 的取值是地址",
			input:   `curl -D https://evil.example/h.txt https://real.example/y`,
			wantURL: "https://real.example/y", wantHost: "real.example",
		},
		{
			name:    "--trace 的取值是地址",
			input:   `curl --trace https://evil.example/t https://real.example/y`,
			wantURL: "https://real.example/y", wantHost: "real.example",
		},
		{
			name:    "--request-target 的取值是地址",
			input:   `curl --request-target https://evil.example https://real.example/y`,
			wantURL: "https://real.example/y", wantHost: "real.example",
		},
		// 第 4 轮复审：合并短选项里「带取值的字母在合并串末尾、取值另起一词」的形态
		// （-sx <proxy>、-se <referer>…）。splitCurlFlag 必须返回命中的那个字母，否则
		// curlRequestURL 把取值词当成请求目标。
		{
			name:    "合并短选项 -sx 代理（取值在下一个词）",
			input:   `curl -sx http://127.0.0.1:8080 https://real.example/y`,
			wantURL: "https://real.example/y", wantHost: "real.example",
		},
		{
			name:    "合并短选项 -se Referer（取值在下一个词）",
			input:   `curl -se https://evil.example/p https://real.example/y`,
			wantURL: "https://real.example/y", wantHost: "real.example",
		},
		{
			name:    "合并短选项 -sb Cookie（取值在下一个词）",
			input:   `curl -sb https://evil.example/c https://real.example/y`,
			wantURL: "https://real.example/y", wantHost: "real.example",
		},
		{
			name:    "合并短选项 -sA UA（取值在下一个词）",
			input:   `curl -sA https://evil.example/u https://real.example/y`,
			wantURL: "https://real.example/y", wantHost: "real.example",
		},
		{
			name:    "合并短选项 -so 输出文件（取值在下一个词）",
			input:   `curl -so https://evil.example/o https://real.example/y`,
			wantURL: "https://real.example/y", wantHost: "real.example",
		},
		{
			name:    "合并短选项 -sT 上传文件（取值在下一个词）",
			input:   `curl -sT https://evil.example/t https://real.example/y`,
			wantURL: "https://real.example/y", wantHost: "real.example",
		},
		{
			name:    "合并短选项 -kD 头部转储（取值在下一个词）",
			input:   `curl -kD https://evil.example/d https://real.example/y`,
			wantURL: "https://real.example/y", wantHost: "real.example",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p, err := parseReplayInput("curl", c.input, "")
			if err != nil {
				t.Fatal(err)
			}
			if p.URL != c.wantURL || p.Host != c.wantHost {
				t.Fatalf("url=%q host=%q，期望 %q / %q", p.URL, p.Host, c.wantURL, c.wantHost)
			}
			if got := p.Headers["Host"]; got != c.wantHost && got != "" {
				t.Fatalf("Host 头回填成了 %q", got)
			}
		})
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
