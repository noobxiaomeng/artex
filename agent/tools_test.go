package agent

import "testing"

// C 证据门槛回归：结构化证据过、纯断言打回、TCP/差分类证据也过。
func TestHasVerifiableEvidence(t *testing.T) {
	ok := []string{
		"GET /api/user?id=1 HTTP/1.1 返回 200，id=2 返回他人手机号",
		"curl -s https://t.example.com/admin | grep root",
		"对照实验：带权限返回 {\"code\":0}，不带 Cookie 返回 403",
		"$ nmap -p 6379 t.example.com\n6379/tcp open redis",
		"两次请求：正常 120ms，注入 sleep(5) 后 5120ms，稳定 3 次",
	}
	for _, ev := range ok {
		if !hasVerifiableEvidence(ev) {
			t.Errorf("应通过: %q", ev)
		}
	}
	bad := []string{"存在SQL注入漏洞", "该站点有越权问题", "接口未授权可访问"}
	for _, ev := range bad {
		if hasVerifiableEvidence(ev) {
			t.Errorf("应打回: %q", ev)
		}
	}
}
