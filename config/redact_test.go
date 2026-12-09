package config

import (
	"strings"
	"testing"
)

// TestRedactDSNKeywordForm 钉住「libpq 关键字值对形态的连接串也打码」。
func TestRedactDSNKeywordForm(t *testing.T) {
	cases := []struct{ in, wantSub string }{
		{"host=127.0.0.1 port=5432 user=artex password=secret123 dbname=artex", "password=****"},
		{"host=127.0.0.1 password='quoted secret' user=artex", "password='****'"},
		{"host=127.0.0.1 password=secret", "password=****"},
	}
	for _, c := range cases {
		out := Redact(c.in)
		if strings.Contains(out, "secret123") || strings.Contains(out, "quoted secret") || strings.Contains(out, "password=secret") {
			t.Errorf("Redact(%q) 仍含明文口令：%q", c.in, out)
		}
		if !strings.Contains(out, c.wantSub) {
			t.Errorf("Redact(%q) = %q，期望含 %q", c.in, out, c.wantSub)
		}
	}
}

// TestRedactDSNParseFailure 钉住「URL 解析失败时不能原样返回」。
func TestRedactDSNParseFailure(t *testing.T) {
	cases := []struct {
		name, in, secret, keep string
	}{
		{name: "URL 含空格", in: "postgres://user:pa ss@127.0.0.1:5432/artex", secret: "user:pa", keep: "****"},
		{name: "URL 查询 host", in: "postgres://user:probe-secret@127.0.0.1:5432/artex?host=/var/run/postgresql", secret: "probe-secret", keep: "127.0.0.1:5432"},
		{name: "URL 查询 password", in: "postgres://user:probe-secret@127.0.0.1:5432/artex?password=other-secret", secret: "probe-secret", keep: "password=****"},
		{name: "口令含 host 文本", in: "postgres://user:myhost=x@127.0.0.1:5432/artex", secret: "myhost=x", keep: "127.0.0.1:5432"},
		{name: "等号附近空格", in: "host = 127.0.0.1 password = probe-secret dbname=artex", secret: "probe-secret", keep: "127.0.0.1"},
		{name: "转义单引号", in: `host=127.0.0.1 password='probe\'secret' dbname=artex`, secret: "probe", keep: "password='****' dbname=artex"},
		{name: "双引号转义", in: `host=127.0.0.1 password="probe\"secret" dbname=artex`, secret: "probe", keep: `password="****" dbname=artex`},
		{name: "畸形 URL 带查询 @", in: "postgres://user:probe-secret@bad%zz/db?options=a@b", secret: "probe-secret", keep: "options=a@b"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out := Redact(tc.in)
			if strings.Contains(out, tc.secret) || strings.Contains(out, "other-secret") {
				t.Fatalf("仍含口令：%q", out)
			}
			if !strings.Contains(out, "****") && !strings.Contains(out, "%2A%2A%2A%2A") {
				t.Fatalf("没有掩码：%s", out)
			}
			if !strings.Contains(out, tc.keep) {
				t.Fatalf("保留定位信息不符合预期：%s，应含 %s", out, tc.keep)
			}
		})
	}
}
