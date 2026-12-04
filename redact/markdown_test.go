package redact

import "testing"

func TestMarkdown(t *testing.T) {
	in := "访问 https://a.test/x?token=abc 后再试。\n\n```http\nGET /me?token=q HTTP/1.1\nCookie: sid=secret\n\nuser=a&password=p\n```\n\n" +
		"```bash\ncurl -s -H 'Authorization: Bearer t' https://a.test/plain\n```\n\n" +
		"收尾一段，没有凭据。"
	want := "访问 https://a.test/x?token=%5BREDACTED%5D 后再试。\n\n```http\nGET /me?token=%5BREDACTED%5D HTTP/1.1\nCookie: [REDACTED]\n\nuser=a&password=%5BREDACTED%5D\n```\n\n" +
		"```bash\ncurl -s -H 'Authorization: [REDACTED]' https://a.test/plain\n```\n\n" +
		"收尾一段，没有凭据。"
	got, changed := Markdown(in)
	if got != want || !changed {
		t.Fatalf("Markdown：changed=%v\n got %q\nwant %q", changed, got, want)
	}
	// 围栏行、行数、CRLF 都原样。
	crlf := "```http\r\nGET / HTTP/1.1\r\nCookie: a=b\r\n```\r\n"
	if got, changed := Markdown(crlf); got != "```http\r\nGET / HTTP/1.1\r\nCookie: [REDACTED]\r\n```\r\n" || !changed {
		t.Fatalf("CRLF：changed=%v got %q", changed, got)
	}
	plain := "# 标题\n\n普通一段。\n\n- 列表项\n\n```json\n{\"user\":\"a\"}\n```"
	if got, changed := Markdown(plain); got != plain || changed {
		t.Fatalf("没有凭据的 Markdown 被改了：changed=%v got %q", changed, got)
	}
	// 没闭合的代码块：吃到结尾。
	if got, changed := Markdown("```\nCookie: a=b"); got != "```\nCookie: [REDACTED]" || !changed {
		t.Fatalf("没闭合的代码块：changed=%v got %q", changed, got)
	}
	if got, changed := Markdown(""); got != "" || changed {
		t.Fatalf("空串：changed=%v got %q", changed, got)
	}
}

// 证据原文常是「一段说明 + 围栏里的报文」：只按报文处理时第一段空行之前是说明文字，认不出请求。
func TestEvidence(t *testing.T) {
	in := "请求如下：\n\n```http\nPOST /login HTTP/1.1\nHost: a.test\nCookie: sid=secret\n\nuser=a&password=p\n```\n"
	want := "请求如下：\n\n```http\nPOST /login HTTP/1.1\nHost: a.test\nCookie: [REDACTED]\n\nuser=a&password=%5BREDACTED%5D\n```\n"
	if got, changed := Evidence(in); got != want || !changed {
		t.Fatalf("说明 + 围栏：changed=%v\n got %q\nwant %q", changed, got, want)
	}
	// 只按报文处理会漏掉同一份证据——钉住这个入口存在的理由。
	if got, _ := HTTPMessage(in); got != in {
		t.Fatalf("前提变了：HTTPMessage 已经能处理这种形态，Evidence 可以简化\n got %q", got)
	}
	// 裸的一条 curl 命令照旧；没有凭据的不动。
	if got, changed := Evidence("curl -s https://a.test/x -H 'Cookie: a=b'"); got != "curl -s https://a.test/x -H 'Cookie: [REDACTED]'" || !changed {
		t.Fatalf("curl：changed=%v got %q", changed, got)
	}
	if got, changed := Evidence("响应 200，返回 index.html"); got != "响应 200，返回 index.html" || changed {
		t.Fatalf("没有凭据：changed=%v got %q", changed, got)
	}
	if got, changed := Evidence(""); got != "" || changed {
		t.Fatalf("空串：changed=%v got %q", changed, got)
	}
}

// 证据原文常常是「命令 + 输出」：命令行前面带提示符，整段并不是以 curl 起头。
func TestHTTPMessageCurlInsideOutput(t *testing.T) {
	in := "$ curl -s https://a.test/api -H 'Cookie: session=abc'\n{\"user\":\"admin\",\"password\":\"x\"}\n"
	want := "$ curl -s https://a.test/api -H 'Cookie: [REDACTED]'\n{\"user\":\"admin\",\"password\":\"x\"}\n"
	if got, changed := HTTPMessage(in); got != want || !changed {
		t.Fatalf("输出里夹着的 curl：changed=%v\n got %q\nwant %q", changed, got, want)
	}
	// 输出正文里的 password 不是凭据头，不动；没有 curl 的命令输出原样。
	plain := "$ nmap -p 80 a.test\n80/tcp open http\n"
	if got, changed := HTTPMessage(plain); got != plain || changed {
		t.Fatalf("普通命令输出：changed=%v got %q", changed, got)
	}
}
