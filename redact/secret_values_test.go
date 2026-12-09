package redact

import (
	"net/url"
	"strings"
	"testing"
)

// TestRedactJSONObjectAndArrayValues 钉住 JSON 里对象/数组形态的凭据值也要整值换掉：
// 旧实现只认标量值（jsonPairRe 的标量分支），"password":{"old":"x"} 与 "credentials":["u","p"]
// 这类写法原样进入脱敏导出包与请求留档，而导出说明声称已替换。
func TestRedactJSONObjectAndArrayValues(t *testing.T) {
	cases := []struct{ name, in, want string }{
		{
			name: "对象值",
			in:   `{"user":"a","password":{"old":"x","new":"y"},"keep":{"a":1}}`,
			want: `{"user":"a","password":"[REDACTED]","keep":{"a":1}}`,
		},
		{
			name: "数组值",
			in:   `{"credentials":["u","p"],"id":7}`,
			want: `{"credentials":"[REDACTED]","id":7}`,
		},
		{
			name: "对象数组混排（值里带花括号与引号）",
			in:   `{"access_token":{"nested":["a\"b",{"c":1}]},"x":1}`,
			want: `{"access_token":"[REDACTED]","x":1}`,
		},
		{
			name: "空白与排版原样保留",
			in:   "{\n  \"password\" : { \"a\" : 1 }\n}",
			want: "{\n  \"password\" : \"[REDACTED]\"\n}",
		},
		{
			name: "非凭据键里的嵌套凭据照旧脱",
			in:   `{"items":[{"password":"p","keep":1}]}`,
			want: `{"items":[{"password":"[REDACTED]","keep":1}]}`,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, changed := Body("application/json", c.in)
			if !changed || got != c.want {
				t.Fatalf("changed=%v\n got %q\nwant %q", changed, got, c.want)
			}
		})
	}
}

// TestRedactPassStyleNames 钉住 *_pass / password[] 一类命名：表单里 password[]=… 是
// 常见写法（PHP / Rails 数组参数），user_pass / login_pass / newpass / oldpass 也是。
// bypass 不是凭据，必须原样（redact_test.go 已钉住 URL 形态，这里再钉表单与 JSON）。
func TestRedactPassStyleNames(t *testing.T) {
	form := "user_pass=u1&login_pass=l1&newpass=n1&oldpass=o1&password%5B%5D=p1&bypass=1&compass=2"
	want := "user_pass=%5BREDACTED%5D&login_pass=%5BREDACTED%5D&newpass=%5BREDACTED%5D&oldpass=%5BREDACTED%5D&password%5B%5D=%5BREDACTED%5D&bypass=1&compass=2"
	if got, changed := Body("application/x-www-form-urlencoded", form); !changed || got != want {
		t.Fatalf("表单：changed=%v\n got %q\nwant %q", changed, got, want)
	}

	jsonIn := `{"user_pass":"a","login_pass":"b","password[]":"c","bypass":1}`
	jsonWant := `{"user_pass":"[REDACTED]","login_pass":"[REDACTED]","password[]":"[REDACTED]","bypass":1}`
	if got, changed := Body("application/json", jsonIn); !changed || got != jsonWant {
		t.Fatalf("JSON：changed=%v\n got %q\nwant %q", changed, got, jsonWant)
	}

	// URL 查询串同一口径。
	urlIn := "https://a.test/x?user_pass=a&password%5B%5D=b&bypass=1"
	urlWant := "https://a.test/x?user_pass=%5BREDACTED%5D&password%5B%5D=%5BREDACTED%5D&bypass=1"
	if got := URL(urlIn); got != urlWant {
		t.Fatalf("URL：\n got %q\nwant %q", got, urlWant)
	}
}

// TestRedactNestedAndPassSuffixNames 钉住两类命名：① 嵌套方括号（user[password] /
// items[0][token]）——只剥尾部下标会漏掉它们；② db_pass / admin_pass / smtp_pass 一类
// 用 "pass" 后缀覆盖，同时 bypass / compass 仍原样。
func TestRedactNestedAndPassSuffixNames(t *testing.T) {
	names := []string{"user[password]", "account[password]", "items[0][token]", "db_pass",
		"admin_pass", "smtp_pass", "mysql_pass", "passphrase"}
	for _, n := range names {
		if !NameIsSecret(n) {
			t.Fatalf("%q 应判为凭据", n)
		}
	}
	for _, n := range []string{"bypass", "compass", "surpass", "trespass", "password_hint", "TOKEN_NAME"} {
		if NameIsSecret(n) {
			t.Fatalf("%q 不是凭据，不该判为凭据", n)
		}
	}

	form := "user%5Bpassword%5D=a&items%5B0%5D%5Btoken%5D=b&db_pass=c&bypass=1&compass=2"
	want := "user%5Bpassword%5D=%5BREDACTED%5D&items%5B0%5D%5Btoken%5D=%5BREDACTED%5D&db_pass=%5BREDACTED%5D&bypass=1&compass=2"
	if got, changed := Body("application/x-www-form-urlencoded", form); !changed || got != want {
		t.Fatalf("表单：changed=%v\n got %q\nwant %q", changed, got, want)
	}

	jsonIn := `{"user[password]":"a","db_pass":"b","bypass":1}`
	jsonWant := `{"user[password]":"[REDACTED]","db_pass":"[REDACTED]","bypass":1}`
	if got, changed := Body("application/json", jsonIn); !changed || got != jsonWant {
		t.Fatalf("JSON：changed=%v\n got %q\nwant %q", changed, got, jsonWant)
	}
}

// TestRedactURLUserinfo 钉住 URL userinfo（user:pass@host）里的凭据：redact.URL 旧实现只按
// '?' 拆查询串，带基本认证凭据的地址在请求重发留档 URL / 证据快照 / 导出 manifest / 入口点
// 与报告正文里原样保留。userinfo 整体换占位符，host:port 保留。
func TestRedactURLUserinfo(t *testing.T) {
	cases := map[string]string{
		"https://user:pass@h/x":                    "https://%5BREDACTED%5D@h/x",
		"https://u:p@h/x?token=1":                  "https://%5BREDACTED%5D@h/x?token=%5BREDACTED%5D",
		"http://user:p%40ss@h.example.test:8443/a": "http://%5BREDACTED%5D@h.example.test:8443/a",
		"https://h/x":                              "https://h/x",
		"https://a.test/noquery":                   "https://a.test/noquery",
		"https://a.test/x?q=1#frag":                "https://a.test/x?q=1#frag",
	}
	for in, want := range cases {
		if got := URL(in); got != want {
			t.Fatalf("URL(%q)\n got %q\nwant %q", in, got, want)
		}
	}

	// URLTokens：自由文本里的地址。
	in := "入口 https://user:pass@h/x?id=1 结束"
	want := "入口 https://%5BREDACTED%5D@h/x?id=1 结束"
	if got, changed := URLTokens(in); !changed || got != want {
		t.Fatalf("URLTokens：changed=%v\n got %q\nwant %q", changed, got, want)
	}

	// 请求行（绝对形式的目标地址）。
	msg := "GET https://u:p@h/x?token=1 HTTP/1.1\r\nHost: h\r\n\r\n"
	wantMsg := "GET https://%5BREDACTED%5D@h/x?token=%5BREDACTED%5D HTTP/1.1\r\nHost: h\r\n\r\n"
	if got, changed := HTTPMessage(msg); !changed || got != wantMsg {
		t.Fatalf("请求行：changed=%v\n got %q\nwant %q", changed, got, wantMsg)
	}

	// curl：引号包着的地址。
	curl := `curl -s 'https://u:p@h/x'`
	wantCurl := `curl -s 'https://%5BREDACTED%5D@h/x'`
	if got, changed := HTTPMessage(curl); !changed || got != wantCurl {
		t.Fatalf("curl：changed=%v\n got %q\nwant %q", changed, got, wantCurl)
	}

	// 没有 userinfo 的地址逐字节不变。
	for _, plain := range []string{"https://a.test/x?q=1", "https://a.test/noquery", "https://a.test/path%20with?q=1"} {
		if got := URL(plain); got != plain {
			t.Fatalf("无凭据的地址被改了：%q → %q", plain, got)
		}
	}
	// 用户名的样子但不在 authority 里（查询串值里的冒号）：不动。
	if got := URL("https://a.test/x?next=u:p"); got != "https://a.test/x?next=u:p" {
		t.Fatalf("查询串里的 u:p 不该被当 userinfo：%q", got)
	}
	// 脱敏结果必须是 RFC 合法的地址：Go 的 net/url 解析不了裸 [REDACTED]（invalid userinfo），
	// 用户在重放器里看到的是「仅支持绝对 http/https URL」而不是「请补回凭据」。
	for _, raw := range []string{"https://user:pass@h/x", "http://u:p@h.example.test:8443/a?x=1"} {
		u, err := url.Parse(URL(raw))
		if err != nil {
			t.Fatalf("脱敏后的地址 Go 解析不了（%v）：%q → %q", err, raw, URL(raw))
		}
		if u.Host == "" {
			t.Fatalf("脱敏后丢了 host：%q → %q", raw, URL(raw))
		}
	}
	_ = strings.TrimSpace
}
