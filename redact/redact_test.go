package redact

// 脱敏单测：凭据只脱「入库的那一份」，发出去的请求不受影响（在 server 的 replay_test.go 里验）。

import (
	"strings"
	"testing"
)

func TestReplayRedactHeaders(t *testing.T) {
	in := map[string]string{
		"Host": "app.example.test", "Authorization": "Bearer abc.def", "Cookie": "sid=1; theme=dark",
		"Proxy-Authorization": "Basic dXNlcjpwYXNz", "X-Api-Key": "k1", "api-key": "k2",
		"X-Auth-Token": "t1", "X-Csrf-Token": "c1", "Content-Type": "application/json",
		"Accept": "*/*", "User-Agent": "x", "X-Custom": "keep", "X-Token-Name": "access",
		"X-Token": "t2", "Authentication": "Basic eDp5", "X-Private-Token": "glpat-x", "X-Secret": "s1",
		"X-Session-Key": "k3", "X-Goog-Api-Key": "g1", "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ==",
		"X-Key-Id": "kid-1", "X-Request-Id": "req-1", "Etag": "\"abc\"", "X-Signature": "sig",
	}
	if !Headers(in) {
		t.Fatal("有凭据头时应报告改过")
	}
	want := map[string]string{
		"Host": "app.example.test", "Authorization": Placeholder, "Cookie": Placeholder,
		"Proxy-Authorization": Placeholder, "X-Api-Key": Placeholder, "api-key": Placeholder,
		"X-Auth-Token": Placeholder, "X-Csrf-Token": Placeholder, "Content-Type": "application/json",
		"Accept": "*/*", "User-Agent": "x", "X-Custom": "keep", "X-Token-Name": "access",
		"X-Token": Placeholder, "Authentication": Placeholder, "X-Private-Token": Placeholder,
		"X-Secret": Placeholder, "X-Session-Key": Placeholder, "X-Goog-Api-Key": Placeholder,
		"Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ==", "X-Key-Id": "kid-1", "X-Request-Id": "req-1",
		"Etag": "\"abc\"", "X-Signature": "sig",
	}
	for name, value := range want {
		if in[name] != value {
			t.Fatalf("%s = %q, want %q", name, in[name], value)
		}
	}
	plain := map[string]string{"Host": "a.example.test", "Accept": "*/*"}
	if Headers(plain) || plain["Host"] != "a.example.test" {
		t.Fatalf("没有凭据头时不应改：changed=true，%v", plain)
	}
}

func TestReplayRedactResponseHeaders(t *testing.T) {
	in := map[string]string{
		"Set-Cookie": "sid=zzz; Path=/; HttpOnly", "Set-Cookie2": "legacy=1", "Content-Type": "text/html",
		"Cache-Control": "no-cache", "Www-Authenticate": `Basic realm="x"`,
	}
	if !Headers(in) {
		t.Fatal("有 Set-Cookie 时应报告改过")
	}
	want := map[string]string{
		"Set-Cookie": Placeholder, "Set-Cookie2": Placeholder, "Content-Type": "text/html",
		"Cache-Control": "no-cache", "Www-Authenticate": `Basic realm="x"`,
	}
	for name, value := range want {
		if in[name] != value {
			t.Fatalf("%s = %q, want %q", name, in[name], value)
		}
	}
}

func TestReplayRedactURL(t *testing.T) {
	cases := map[string]string{
		// 只换值，参数名、顺序、编码方式都不动。
		"https://app.example.test/login?username=admin&password=p%40ss&next=/home":                             "https://app.example.test/login?username=admin&password=%5BREDACTED%5D&next=/home",
		"https://a.test/x?access_token=abc&client_secret=x&api_key=y&PHPSESSID=z&user_password=q&csrf_token=c": "https://a.test/x?access_token=%5BREDACTED%5D&client_secret=%5BREDACTED%5D&api_key=%5BREDACTED%5D&PHPSESSID=%5BREDACTED%5D&user_password=%5BREDACTED%5D&csrf_token=%5BREDACTED%5D",
		"https://a.test/x?sessionid=abc&my-session-id=def&private_key=k&credentials=u:p":                       "https://a.test/x?sessionid=%5BREDACTED%5D&my-session-id=%5BREDACTED%5D&private_key=%5BREDACTED%5D&credentials=%5BREDACTED%5D",
		"https://a.test/x?pass=1&pwd=2&auth=3":                                                                 "https://a.test/x?pass=%5BREDACTED%5D&pwd=%5BREDACTED%5D&auth=%5BREDACTED%5D",
		"https://a.test/x?token=":                                                                              "https://a.test/x?token=%5BREDACTED%5D",
		// 不像凭据的名字：原样。
		"https://a.test/path%20with?q=1&id=2":                                     "https://a.test/path%20with?q=1&id=2",
		"https://a.test/x?password_hint=keep&signature=sig&bypass=1&TOKEN_NAME=t": "https://a.test/x?password_hint=keep&signature=sig&bypass=1&TOKEN_NAME=t",
		"https://a.test/noquery":                                                  "https://a.test/noquery",
		"https://a.test/x?a=1#frag":                                               "https://a.test/x?a=1#frag",
		"https://a.test/x?password":                                               "https://a.test/x?password",
		"":                                                                        "",
	}
	for in, want := range cases {
		if got := URL(in); got != want {
			t.Fatalf("redactURL(%q)\n got %q\nwant %q", in, got, want)
		}
	}
}

func TestReplayRedactBodyForm(t *testing.T) {
	in := "username=admin&password=p%40ss+1&id=7&csrf_token=abc&keep=a%3Db&flag&="
	want := "username=admin&password=%5BREDACTED%5D&id=7&csrf_token=%5BREDACTED%5D&keep=a%3Db&flag&="
	got, changed := Body("application/x-www-form-urlencoded; charset=UTF-8", in)
	if got != want || !changed {
		t.Fatalf("表单：changed=%v\n got %q\nwant %q", changed, got, want)
	}
	// 没有内容类型、但整段都是 name=value 形态：按表单处理（Burp 原始报文里常常漏写 Content-Type）。
	if got, changed = Body("", "a=1&passwd=x"); got != "a=1&passwd=%5BREDACTED%5D" || !changed {
		t.Fatalf("无内容类型的表单：changed=%v got %q", changed, got)
	}
	// 没有凭据参数：原样，不报告改过。
	if got, changed = Body("application/x-www-form-urlencoded", "a=1&b=2"); got != "a=1&b=2" || changed {
		t.Fatalf("无凭据的表单：changed=%v got %q", changed, got)
	}
	// 没有内容类型、又不是纯 name=value 形态：不动。
	for _, body := range []string{"hello world", "a=1&this has no equals sign", "{\n  \"a\": 1\n}"} {
		if got, changed = Body("", body); got != body || changed {
			t.Fatalf("无内容类型的非表单正文被改了：changed=%v got %q", changed, got)
		}
	}
}

func TestReplayRedactBodyJSON(t *testing.T) {
	in := "{\n  \"user\": \"admin\",\n  \"password\": \"p@ss\",\n  \"nested\": {\"access_token\": \"abc\", \"keep\": \"my password is nested\"},\n" +
		"  \"n\": 1,\n  \"private_key\": \"-----BEGIN-----\",\n  \"password_hint\": \"hint\"\n}"
	want := "{\n  \"user\": \"admin\",\n  \"password\": \"[REDACTED]\",\n  \"nested\": {\"access_token\": \"[REDACTED]\", \"keep\": \"my password is nested\"},\n" +
		"  \"n\": 1,\n  \"private_key\": \"[REDACTED]\",\n  \"password_hint\": \"hint\"\n}"
	for _, contentType := range []string{"application/json", "application/json; charset=utf-8", "application/vnd.api+json"} {
		got, changed := Body(contentType, in)
		if got != want || !changed {
			t.Fatalf("JSON（%s）：changed=%v\n got %q\nwant %q", contentType, changed, got, want)
		}
	}
	// 数组里的对象、非字符串值、转义引号。
	in2 := `[{"password":"a","x":1},{"token":123456},{"secret":null,"refresh_token":true},{"note":"he said \"hi\""}]`
	want2 := `[{"password":"[REDACTED]","x":1},{"token":"[REDACTED]"},{"secret":"[REDACTED]","refresh_token":"[REDACTED]"},{"note":"he said \"hi\""}]`
	if got, changed := Body("application/json", in2); got != want2 || !changed {
		t.Fatalf("JSON 数组：changed=%v\n got %q\nwant %q", changed, got, want2)
	}
	// 没有凭据键：原样。
	if got, changed := Body("application/json", `{"a":"password","b":1}`); got != `{"a":"password","b":1}` || changed {
		t.Fatalf("无凭据键的 JSON：changed=%v got %q", changed, got)
	}
	// 标称 JSON 但不是合法 JSON：不动（宁可留原文，也不乱改）。
	broken := `{"password": "abc`
	if got, changed := Body("application/json", broken); got != broken || changed {
		t.Fatalf("坏掉的 JSON：changed=%v got %q", changed, got)
	}
}

func TestReplayRedactBodyMultipart(t *testing.T) {
	boundary := "----WebKitFormBoundaryABC123"
	contentType := "multipart/form-data; boundary=" + boundary
	in := "--" + boundary + "\r\nContent-Disposition: form-data; name=\"username\"\r\n\r\nadmin\r\n" +
		"--" + boundary + "\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\np@ss\r\n" +
		"--" + boundary + "\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.txt\"\r\nContent-Type: text/plain\r\n\r\nfile body\r\n" +
		"--" + boundary + "--\r\n"
	want := strings.Replace(in, "p@ss", Placeholder, 1)
	got, changed := Body(contentType, in)
	if got != want || !changed {
		t.Fatalf("multipart：changed=%v\n got %q\nwant %q", changed, got, want)
	}
	// boundary 带引号的写法。
	quoted := `multipart/form-data; boundary="` + boundary + `"`
	if got, changed = Body(quoted, in); got != want || !changed {
		t.Fatalf("multipart（带引号的 boundary）：changed=%v got %q", changed, got)
	}
	// 没有凭据字段：原样。
	plain := "--" + boundary + "\r\nContent-Disposition: form-data; name=\"username\"\r\n\r\nadmin\r\n--" + boundary + "--\r\n"
	if got, changed = Body(contentType, plain); got != plain || changed {
		t.Fatalf("无凭据字段的 multipart：changed=%v got %q", changed, got)
	}
	// 内容类型里没有 boundary：不动。
	if got, changed = Body("multipart/form-data", in); got != in || changed {
		t.Fatalf("没有 boundary 的 multipart：changed=%v got %q", changed, got)
	}
}

func TestReplayRedactBodyLeavesOtherTypes(t *testing.T) {
	for _, tc := range []struct{ contentType, body string }{
		{"text/xml", "<login><password>x</password></login>"},
		{"text/plain", "password=x"},
		{"application/graphql", `{"query":"mutation{login(password:\"x\")}"}`},
		{"application/octet-stream", "\x00\x01password"},
		{"", ""},
	} {
		if got, changed := Body(tc.contentType, tc.body); got != tc.body || changed {
			t.Fatalf("%s：changed=%v got %q", tc.contentType, changed, got)
		}
	}
}

func TestHTTPMessageRequest(t *testing.T) {
	in := "POST /login?next=/home&token=abc HTTP/1.1\r\nHost: app.example.test\r\nCookie: sid=secret; theme=dark\r\n" +
		"X-Forwarded-For: 127.0.0.1\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nuser=admin&password=p%40ss&next=/home"
	want := "POST /login?next=/home&token=%5BREDACTED%5D HTTP/1.1\r\nHost: app.example.test\r\nCookie: [REDACTED]\r\n" +
		"X-Forwarded-For: 127.0.0.1\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nuser=admin&password=%5BREDACTED%5D&next=/home"
	if got, changed := HTTPMessage(in); got != want || !changed {
		t.Fatalf("请求报文：changed=%v\n got %q\nwant %q", changed, got, want)
	}
	// 没有凭据：逐字节原样。
	plain := "GET /a/b?q=1 HTTP/1.1\r\nHost: a.test\r\nAccept: */*\r\n\r\n"
	if got, changed := HTTPMessage(plain); got != plain || changed {
		t.Fatalf("无凭据的请求被改了：changed=%v got %q", changed, got)
	}
	// 只有请求行。
	if got, changed := HTTPMessage("GET /x?api_key=k HTTP/1.1"); got != "GET /x?api_key=%5BREDACTED%5D HTTP/1.1" || !changed {
		t.Fatalf("只有请求行：changed=%v got %q", changed, got)
	}
}

func TestHTTPMessageResponse(t *testing.T) {
	// 响应只脱头；正文里的 password / token 正是「敏感信息泄露」的证据，不动。
	in := "HTTP/1.1 200 OK\r\nSet-Cookie: sid=zzz; Path=/\r\nContent-Type: application/json\r\nX-Token: t\r\n\r\n{\"password\":\"leaked\",\"token\":\"leaked-too\"}"
	want := "HTTP/1.1 200 OK\r\nSet-Cookie: [REDACTED]\r\nContent-Type: application/json\r\nX-Token: [REDACTED]\r\n\r\n{\"password\":\"leaked\",\"token\":\"leaked-too\"}"
	if got, changed := HTTPMessage(in); got != want || !changed {
		t.Fatalf("响应报文：changed=%v\n got %q\nwant %q", changed, got, want)
	}
}

func TestHTTPMessageFoldedAndLowercaseHeaders(t *testing.T) {
	in := "GET / HTTP/1.1\ncookie: sid=abc;\n  other=1\nauthorization: Bearer x\nAccept: */*\n\n"
	want := "GET / HTTP/1.1\ncookie: [REDACTED]\n  [REDACTED]\nauthorization: [REDACTED]\nAccept: */*\n\n"
	if got, changed := HTTPMessage(in); got != want || !changed {
		t.Fatalf("折行头 / 小写头：changed=%v\n got %q\nwant %q", changed, got, want)
	}
}

func TestHTTPMessageWithoutRequestLine(t *testing.T) {
	// 没有请求行、但头部里有只有请求才会有的头（Host / Cookie）：按请求处理，正文也脱。
	in := "Host: a.test\nCookie: sid=x\nContent-Type: application/json\n\n{\"user\":\"a\",\"password\":\"p\"}"
	want := "Host: a.test\nCookie: [REDACTED]\nContent-Type: application/json\n\n{\"user\":\"a\",\"password\":\"[REDACTED]\"}"
	if got, changed := HTTPMessage(in); got != want || !changed {
		t.Fatalf("无请求行的请求：changed=%v\n got %q\nwant %q", changed, got, want)
	}
	// 分不清是请求还是响应：只脱头，正文不动。
	in = "Set-Cookie: sid=x\nContent-Type: application/json\n\n{\"password\":\"leaked\"}"
	want = "Set-Cookie: [REDACTED]\nContent-Type: application/json\n\n{\"password\":\"leaked\"}"
	if got, changed := HTTPMessage(in); got != want || !changed {
		t.Fatalf("无起始行的报文：changed=%v\n got %q\nwant %q", changed, got, want)
	}
	// 普通文字：不动。
	for _, text := range []string{"", "以普通用户登录后访问个人中心", "GET /x HTTP/1.1 一行说明: 不是头"} {
		if got, changed := HTTPMessage(text); got != text || changed {
			t.Fatalf("普通文字被改了：changed=%v got %q", changed, got)
		}
	}
}

func TestHTTPMessageCurl(t *testing.T) {
	in := `curl -s 'https://app.example.test/api/me?access_token=abc&id=7' -H 'Cookie: sid=secret; x=1' -H "X-Api-Key: k1" -H 'Accept: application/json' -b 'sid=from-b' -u admin:s3cret --data-raw 'user=admin&password=pw'`
	want := `curl -s 'https://app.example.test/api/me?access_token=%5BREDACTED%5D&id=7' -H 'Cookie: [REDACTED]' -H "X-Api-Key: [REDACTED]" -H 'Accept: application/json' -b '[REDACTED]' -u admin:[REDACTED] --data-raw 'user=admin&password=%5BREDACTED%5D'`
	if got, changed := HTTPMessage(in); got != want || !changed {
		t.Fatalf("curl：changed=%v\n got %q\nwant %q", changed, got, want)
	}
	// JSON 体：命令里声明了 JSON 内容类型才按 JSON 处理。
	in = `curl https://a.test/api -H 'Content-Type: application/json' -d '{"user":"a","password":"x"}'`
	want = `curl https://a.test/api -H 'Content-Type: application/json' -d '{"user":"a","password":"[REDACTED]"}'`
	if got, changed := HTTPMessage(in); got != want || !changed {
		t.Fatalf("curl JSON：changed=%v\n got %q\nwant %q", changed, got, want)
	}
	// 没有凭据：原样。
	plain := `curl -s https://a.test/x?q=1 -H 'Accept: */*' -d 'a=1&b=2'`
	if got, changed := HTTPMessage(plain); got != plain || changed {
		t.Fatalf("无凭据的 curl 被改了：changed=%v got %q", changed, got)
	}
}

func TestURLTokens(t *testing.T) {
	in := "先登录，再访问 https://app.example.test/x?token=abc&id=1（管理员）；入口 https://a.test/plain"
	want := "先登录，再访问 https://app.example.test/x?token=%5BREDACTED%5D&id=1（管理员）；入口 https://a.test/plain"
	if got, changed := URLTokens(in); got != want || !changed {
		t.Fatalf("URLTokens：changed=%v\n got %q\nwant %q", changed, got, want)
	}
	if got, changed := URLTokens("没有地址的说明"); got != "没有地址的说明" || changed {
		t.Fatalf("没有地址：changed=%v got %q", changed, got)
	}
}
